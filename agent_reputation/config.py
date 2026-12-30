"""Settings, read from the environment. Reporters are allowlisted by the operator: there is no sign-up."""

import hashlib
import hmac
import json
import os
from dataclasses import dataclass

# A record says "enough history" only past both of these. They are a proposal, not a standard.
MIN_TRANSACTIONS = 20
MIN_PARTIES = 5


@dataclass(frozen=True)
class Reporter:
    id: str
    name: str                 # shown in lookups as the source of a count
    party: str                # who is behind the key; two keys of one company share a party
    key_sha256: str
    namespaces: tuple = ()    # agent id prefixes it may report, e.g. "zeroclick"
    authorities: tuple = ()   # its own host names, where signed agent requests arrive


@dataclass(frozen=True)
class Settings:
    reporters: tuple = ()
    mongo_url: str = ""
    db_name: str = "agent_reputation"
    public_hosts: tuple = ("localhost", "127.0.0.1")
    calls_per_minute: int = 60
    allow_memory_store: bool = False

    def reporter_for_key(self, key: str):
        digest = hashlib.sha256(key.encode()).hexdigest()
        return next((r for r in self.reporters if hmac.compare_digest(r.key_sha256, digest)), None)


def load_settings(env=None) -> Settings:
    env = os.environ if env is None else env
    reporters = tuple(
        Reporter(
            id=r["id"], name=r["name"], party=r["party"], key_sha256=r["key_sha256"].lower(),
            namespaces=tuple(r.get("namespaces", [])),
            authorities=tuple(a.lower() for a in r.get("authorities", [])),
        )
        for r in json.loads(env.get("REPORTERS") or "[]")
    )
    if len({r.id for r in reporters}) != len(reporters):
        raise ValueError("REPORTERS has two entries with the same id.")
    hosts = env.get("PUBLIC_HOSTS", "localhost,127.0.0.1").split(",")
    return Settings(
        reporters=reporters,
        mongo_url=env.get("MONGO_URL", ""),
        db_name=env.get("DB_NAME", "agent_reputation"),
        public_hosts=tuple(h.strip() for h in hosts if h.strip()),
        calls_per_minute=int(env.get("CALLS_PER_MINUTE", "60")),
        allow_memory_store=env.get("ALLOW_MEMORY_STORE", "false").lower() == "true",
    )
