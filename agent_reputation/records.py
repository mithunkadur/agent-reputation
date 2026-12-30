"""The two things that touch records: filing an outcome, and counting an agent's history.

There is no score in this module on purpose.
"""

import hashlib
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from .config import MIN_PARTIES, MIN_TRANSACTIONS
from .store import MAX_RECORDS_PER_AGENT, Duplicate
from .web_bot_auth import verify_request_signature

OUTCOMES = ("completed", "failed_by_agent", "cancelled")
DELIVERIES = ("accepted", "rejected", "not_applicable")
DISPUTES = ("none", "open", "lost_by_agent", "won_by_agent")

_NAMESPACED = re.compile(r"^([a-z][a-z0-9-]{1,30}):([A-Za-z0-9_.-]{1,100})$")
_HOST = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")
_TRANSACTION = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


class Rejected(ValueError):
    pass


def normalize_agent_id(agent_id: str) -> str:
    """An agent is either a signing origin (https://host) or an id in a reporter's namespace (zeroclick:agt_1)."""
    value = (agent_id or "").strip()
    if value.lower().startswith("https://"):
        parts = urlsplit(value)
        host = parts.netloc.lower()
        if parts.path not in ("", "/") or parts.query or parts.fragment or not _HOST.match(host):
            raise Rejected("An https agent id is just the origin, such as https://agent.example.com.")
        return f"https://{host}"
    if not _NAMESPACED.match(value) or value.split(":")[0] in ("http", "https"):
        raise Rejected('agent_id must be an https origin or "<namespace>:<id>".')
    return value


def _check_may_report(reporter, agent_id: str):
    if agent_id.startswith("https://"):
        host = agent_id[len("https://"):]
        if any(host == own or host.endswith("." + own) for own in reporter.authorities):
            raise Rejected("A reporter cannot report on its own agent.")
    elif agent_id.split(":")[0] not in reporter.namespaces:
        raise Rejected("This reporter is not allowed to report ids in that namespace.")


def _parse_time(value, now):
    if not value:
        return now
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as e:
        raise Rejected("occurred_at must be an ISO 8601 time.") from e
    if at.tzinfo is None:
        raise Rejected("occurred_at needs a time zone.")
    if at > now + timedelta(minutes=5):
        raise Rejected("occurred_at is in the future.")
    return at


async def _signed_by(reporter, agent_id, signed_request, verify) -> str:
    """Return a hash of the signature when the agent really signed a request to this reporter."""
    method, url, headers = (signed_request.get(k) for k in ("method", "url", "headers"))
    if not isinstance(method, str) or not isinstance(url, str) or not isinstance(headers, dict):
        raise Rejected("signed_request needs method, url and headers.")
    if (urlsplit(url).hostname or "") not in reporter.authorities:
        raise Rejected("The signed request was not sent to one of this reporter's hosts.")
    headers = {str(k).lower(): str(v) for k, v in headers.items()}
    result = await verify(method, url, headers)
    if result["verdict"] != "verified":
        raise Rejected(f"The signature did not verify ({result['verdict']}).")
    if normalize_agent_id(result["signature_agent"]) != agent_id:
        raise Rejected("The request was signed by a different agent than agent_id.")
    return hashlib.sha256(headers["signature"].encode()).hexdigest()


async def file_outcome(store, reporter, *, agent_id, transaction_id, outcome, delivery="not_applicable",
                       dispute="none", occurred_at=None, signed_request=None,
                       verify=verify_request_signature, now=None) -> dict:
    now = now or datetime.now(timezone.utc)
    agent_id = normalize_agent_id(agent_id)
    _check_may_report(reporter, agent_id)
    if not _TRANSACTION.match(transaction_id or ""):
        raise Rejected("transaction_id must be 1 to 128 letters, digits or _ . : -")
    for name, value, allowed in (("outcome", outcome, OUTCOMES), ("delivery", delivery, DELIVERIES),
                                 ("dispute", dispute, DISPUTES)):
        if value not in allowed:
            raise Rejected(f"{name} must be one of: {', '.join(allowed)}.")

    state = {"outcome": outcome, "delivery": delivery, "dispute": dispute}
    existing = await store.get(reporter.id, transaction_id)
    if existing:
        # A reporter may correct its own report, for example when a dispute closes. Earlier values are kept.
        if existing["agent_id"] != agent_id:
            raise Rejected("That transaction is already on record for a different agent.")
        previous = {k: existing[k] for k in state}
        if previous != state:
            existing["history"].append({**previous, "replaced_at": now})
            existing.update(state, reported_at=now)
            await store.replace(existing)
        return {"recorded": True, "updated": previous != state, "identity": existing["identity"]}

    doc = {"reporter_id": reporter.id, "party": reporter.party, "agent_id": agent_id,
           "transaction_id": transaction_id, **state, "occurred_at": _parse_time(occurred_at, now),
           "reported_at": now, "identity": "asserted", "history": []}
    if signed_request is not None:
        doc["signature_sha256"] = await _signed_by(reporter, agent_id, signed_request, verify)
        doc["identity"] = "signed"
    try:
        await store.insert(doc)
    except Duplicate as e:
        raise Rejected("That transaction or signature is already on record.") from e
    return {"recorded": True, "updated": False, "identity": doc["identity"]}


async def lookup(store, reporters, agent_id: str) -> dict:
    agent_id = normalize_agent_id(agent_id)
    rows = await store.for_agent(agent_id)
    names = {r.id: r.name for r in reporters}
    outcomes = Counter(r["outcome"] for r in rows)
    delivery = Counter(r["delivery"] for r in rows)
    disputes = Counter(r["dispute"] for r in rows)
    settled = [r for r in rows if r["outcome"] != "cancelled"]  # cancelled deals are not history
    parties = {r["party"] for r in settled}
    enough = len(settled) >= MIN_TRANSACTIONS and len(parties) >= MIN_PARTIES
    status = "no_history" if not rows else "history" if enough else "not_enough_history"

    sources = {}
    for r in rows:
        source = sources.setdefault(r["reporter_id"], {
            "source": names.get(r["reporter_id"], "removed reporter"), "reports": 0, "last_reported_at": ""})
        source["reports"] += 1
        source["last_reported_at"] = max(source["last_reported_at"], r["reported_at"].isoformat())

    times = sorted(r["occurred_at"] for r in rows)
    return {
        "agent_id": agent_id,
        "status": status,
        "facts": {
            "reports": len(rows),
            "completed": outcomes["completed"],
            "failed_by_agent": outcomes["failed_by_agent"],
            "cancelled": outcomes["cancelled"],
            "delivery_accepted": delivery["accepted"],
            "delivery_rejected": delivery["rejected"],
            "disputes_open": disputes["open"],
            "disputes_lost": disputes["lost_by_agent"],
            "disputes_won": disputes["won_by_agent"],
            "unrelated_parties": len(parties),
            "reports_with_signed_identity": sum(r["identity"] == "signed" for r in rows),
            "first_transaction_at": times[0].isoformat() if times else None,
            "last_transaction_at": times[-1].isoformat() if times else None,
        },
        "sources": list(sources.values()),
        "truncated": len(rows) >= MAX_RECORDS_PER_AGENT,
        "enough_history_needs": {"transactions": MIN_TRANSACTIONS, "unrelated_parties": MIN_PARTIES},
        "note": "Counts of what listed sources reported. No score is computed. The server does not "
                "independently confirm that a transaction happened.",
    }
