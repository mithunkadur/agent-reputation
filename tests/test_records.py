import asyncio
import base64
import hashlib
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from agent_reputation.config import Reporter, load_settings
from agent_reputation.records import Rejected, file_outcome, lookup, normalize_agent_id
from agent_reputation.store import MemoryStore
from agent_reputation.web_bot_auth import is_public_address, thumbprint, verify_request_signature

run = asyncio.run


def reporter(n, party=None):
    return Reporter(id=f"r{n}", name=f"Shop {n}", party=party or f"p{n}", key_sha256="0" * 64,
                    namespaces=("zeroclick",), authorities=(f"shop{n}.example",))


async def file(store, rep, tx, **kw):
    kw.setdefault("agent_id", "zeroclick:agt_1")
    kw.setdefault("outcome", "completed")
    return await file_outcome(store, rep, transaction_id=tx, **kw)


def test_unknown_agent_has_no_history_and_no_score():
    result = run(lookup(MemoryStore(), [], "zeroclick:agt_1"))
    assert result["status"] == "no_history"
    assert result["facts"]["reports"] == 0
    assert "score" not in result


@pytest.mark.parametrize("parties,count,status", [(5, 20, "history"), (4, 20, "not_enough_history"),
                                                  (5, 19, "not_enough_history")])
def test_history_needs_both_volume_and_unrelated_parties(parties, count, status):
    async def go():
        store, reps = MemoryStore(), [reporter(n) for n in range(parties)]
        for i in range(count):
            await file(store, reps[i % parties], f"tx{i}")
        return await lookup(store, reps, "zeroclick:agt_1")
    assert run(go())["status"] == status


def test_two_keys_of_one_company_are_one_party_and_cancelled_deals_do_not_count():
    async def go():
        store, reps = MemoryStore(), [reporter(1, "acme"), reporter(2, "acme")]
        await file(store, reps[0], "a")
        await file(store, reps[1], "b", outcome="cancelled")
        return await lookup(store, reps, "zeroclick:agt_1")
    facts = run(go())["facts"]
    assert (facts["unrelated_parties"], facts["completed"], facts["cancelled"]) == (1, 1, 1)


def test_correction_replaces_the_count_and_keeps_history():
    async def go():
        store, rep = MemoryStore(), reporter(1)
        await file(store, rep, "a", dispute="open")
        again = await file(store, rep, "a", dispute="won_by_agent")
        return again, await lookup(store, [rep], "zeroclick:agt_1"), await store.get("r1", "a")
    again, result, row = run(go())
    assert again["updated"] is True
    assert (result["facts"]["reports"], result["facts"]["disputes_open"], result["facts"]["disputes_won"]) == (1, 0, 1)
    assert row["history"][0]["dispute"] == "open"


@pytest.mark.parametrize("kwargs", [
    {"agent_id": "other:agt_1"},                 # namespace the reporter was not given
    {"agent_id": "https://bot.shop1.example"},   # the reporter's own agent
    {"agent_id": "just-a-name"},
    {"outcome": "great"},
    {"occurred_at": "2999-01-01T00:00:00Z"},
])
def test_bad_reports_are_rejected(kwargs):
    with pytest.raises(Rejected):
        run(file(MemoryStore(), reporter(1), "a", **kwargs))


def test_a_transaction_cannot_move_to_another_agent():
    async def go():
        store, rep = MemoryStore(), reporter(1)
        await file(store, rep, "a")
        await file(store, rep, "a", agent_id="zeroclick:agt_2")
    with pytest.raises(Rejected):
        run(go())


def test_agent_id_is_normalized():
    assert normalize_agent_id("HTTPS://Bot.Example/") == "https://bot.example"


def signed(url, created):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(public).rstrip(b"=").decode()}
    params = (f'("@authority" "signature-agent");created={created};expires={created + 300};'
              f'keyid="{thumbprint(jwk)}";tag="web-bot-auth"')
    base = (f'"@authority": {url.split("/")[2]}\n"signature-agent": "https://bot.example"\n'
            f'"@signature-params": {params}')
    headers = {"Signature-Agent": '"https://bot.example"', "Signature-Input": f"sig1={params}",
               "Signature": f"sig1=:{base64.b64encode(private.sign(base.encode())).decode()}:"}

    async def directory(_origin):
        return {"keys": [jwk]}

    async def verify(method, url, headers):
        return await verify_request_signature(method, url, headers, fetch=directory)

    return {"method": "GET", "url": url, "headers": headers}, verify


def now():
    return int(datetime.now(timezone.utc).timestamp())


def test_signature_verdicts():
    request, verify = signed("https://shop1.example/buy", now())
    assert run(verify(**request)) == {"verdict": "verified", "signature_agent": "https://bot.example"}
    moved = {**request, "url": "https://shop2.example/buy"}
    assert run(verify(**moved))["verdict"] == "invalid_signature"
    old, verify_old = signed("https://shop1.example/buy", now() - 3600)
    assert run(verify_old(**old))["verdict"] == "outside_validity_window"
    assert run(verify("GET", "https://shop1.example/", {}))["verdict"] == "not_signed"


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "::ffff:8.8.8.8"])
def test_private_addresses_are_never_dialled(address):
    assert not is_public_address(address)


def test_signed_identity_is_recorded_once_and_only_for_the_reporters_own_host():
    request, verify = signed("https://shop1.example/buy", now())

    async def go():
        store, rep = MemoryStore(), reporter(1)
        kw = {"agent_id": "https://bot.example", "signed_request": request, "verify": verify}
        first = await file(store, rep, "a", **kw)
        with pytest.raises(Rejected):   # same signature, second transaction
            await file(store, rep, "b", **kw)
        with pytest.raises(Rejected):   # captured at shop1, replayed by shop2
            await file(store, reporter(2), "c", **kw)
        with pytest.raises(Rejected):   # signed by bot.example, filed against someone else
            await file(store, rep, "d", **{**kw, "agent_id": "https://other.example"})
        return first, await lookup(store, [rep], "https://bot.example")
    first, result = run(go())
    assert first["identity"] == "signed"
    assert result["facts"]["reports_with_signed_identity"] == 1


def test_reporter_keys_are_matched_by_hash():
    digest = hashlib.sha256(b"rk_secret").hexdigest()
    settings = load_settings({"REPORTERS": f'[{{"id":"a","name":"A","party":"a","key_sha256":"{digest}"}}]'})
    assert settings.reporter_for_key("rk_secret").id == "a"
    assert settings.reporter_for_key("nope") is None
