"""Check a Web Bot Auth signature (RFC 9421 HTTP Message Signatures, tag "web-bot-auth", Ed25519 only).

The signer names itself in Signature-Agent and publishes its keys at a well-known path on that origin.
Fetching that path means calling a host the caller chose, so only public addresses on port 443 are
dialled, the address that was checked is the one connected to, redirects are not followed and the
body is capped.

Not yet tested against third-party signers.
"""

import asyncio
import base64
import hashlib
import ipaddress
import json
import re
import socket
import time
from urllib.parse import urlsplit

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"
MAX_DIRECTORY_BYTES = 65_536
SKEW = 60

_MEMBER = re.compile(r'\s*([a-z*][a-z0-9_.*-]*)=(\((?:"[^"]*"(?:;[^\s()]+)?\s*)*\)(?:;[^,]*)?|"[^"]*"|:[^:]*:)\s*(?:,|$)')
_ITEM = re.compile(r'"([^"]*)"(?:;key="([^"]*)")?')
_PARAM = re.compile(r';\s*([a-z]+)=("[^"]*"|\d+)')
_BLOCKED = tuple(ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "fec0::/10", "192.88.99.0/24"))


def is_public_address(value: str) -> bool:
    address = ipaddress.ip_address(value.split("%")[0])
    if getattr(address, "ipv4_mapped", None) is not None:
        return False
    if not address.is_global or address.is_multicast or address.is_reserved:
        return False
    return not any(address.version == net.version and address in net for net in _BLOCKED)


async def fetch_directory(origin: str) -> dict:
    host = urlsplit(origin).hostname
    infos = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    addresses = [info[4][0] for info in infos]
    if not addresses or not all(is_public_address(a) for a in addresses):
        raise ValueError("not a public host")
    ip = f"[{addresses[0]}]" if ":" in addresses[0] else addresses[0]
    async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
        async with client.stream("GET", f"https://{ip}{DIRECTORY_PATH}", headers={"Host": host},
                                 extensions={"sni_hostname": host}) as response:
            if response.status_code != 200:
                raise ValueError(f"HTTP {response.status_code}")
            body = b""
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > MAX_DIRECTORY_BYTES:
                    raise ValueError("directory too large")
    return json.loads(body)


def _members(header: str) -> dict:
    out, position = {}, 0
    while position < len(header):
        match = _MEMBER.match(header, position)
        if not match:
            raise ValueError("cannot parse signature header")
        out[match.group(1)] = match.group(2)
        position = match.end()
    return out


def thumbprint(jwk: dict) -> str:
    """RFC 7638 thumbprint of an Ed25519 key."""
    canonical = json.dumps({k: jwk[k] for k in ("crv", "kty", "x")}, separators=(",", ":"), sort_keys=True)
    return base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b"=").decode()


def _component(name: str, key: str, method: str, url: str, headers: dict) -> str:
    parts = urlsplit(url)
    derived = {
        "@authority": parts.netloc.lower().removesuffix(":443"),
        "@method": method.upper(),
        "@scheme": parts.scheme.lower(),
        "@target-uri": url,
        "@path": parts.path or "/",
        "@query": "?" + parts.query,
    }
    if name.startswith("@"):
        return derived[name]
    value = " ".join(headers[name].split())
    return _members(value)[key] if key else value


def _result(verdict: str, signature_agent=None) -> dict:
    return {"verdict": verdict, "signature_agent": signature_agent}


async def verify_request_signature(method: str, url: str, headers: dict, at=None, fetch=fetch_directory) -> dict:
    """verdict: verified, not_signed, malformed, directory_unavailable, key_not_found,
    invalid_signature or outside_validity_window. Only "verified" means the signer was proven."""
    headers = {k.lower(): v.strip() for k, v in headers.items()}
    if "signature" not in headers or "signature-input" not in headers:
        return _result("not_signed")
    try:
        inputs = _members(headers["signature-input"])
        label = next((k for k, v in inputs.items() if 'tag="web-bot-auth"' in v), None)
        if label is None:
            return _result("not_signed")
        raw = inputs[label]
        inner, tail = raw[1:].split(")", 1)
        covered = [(m.group(0), m.group(1), m.group(2)) for m in _ITEM.finditer(inner)]
        params = {k: v.strip('"') for k, v in _PARAM.findall(tail)}
        names = [name for _, name, _ in covered]
        if "@authority" not in names or "signature-agent" not in names or params.get("alg", "ed25519") != "ed25519":
            return _result("malformed")
        created, expires = int(params["created"]), int(params["expires"])
        signature = base64.b64decode(_members(headers["signature"])[label].strip(":"), validate=True)
        agent = headers["signature-agent"]
        if not agent.startswith('"'):
            agent = _members(agent)[label]
        parts = urlsplit(agent.strip('"'))
        if parts.scheme != "https" or not parts.hostname or parts.netloc.lower() != parts.hostname:
            return _result("malformed")
        origin = f"https://{parts.hostname}"
        lines = [f"{item}: {_component(name, key, method, url, headers)}" for item, name, key in covered]
        base = "\n".join(lines + [f'"@signature-params": {raw}']).encode()
    except (KeyError, ValueError):
        return _result("malformed")

    try:
        keys = (await fetch(origin))["keys"]
        jwk = next((k for k in keys if k.get("kty") == "OKP" and k.get("crv") == "Ed25519"
                    and thumbprint(k) == params.get("keyid")), None)
        if jwk is None:
            return _result("key_not_found", origin)
        public = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(jwk["x"] + "=="))
    except (KeyError, TypeError, ValueError, AttributeError, OSError, httpx.HTTPError):
        return _result("directory_unavailable", origin)
    try:
        public.verify(signature, base)
    except InvalidSignature:
        return _result("invalid_signature", origin)
    at = time.time() if at is None else at
    if created > at + SKEW or expires < at - SKEW:
        return _result("outside_validity_window", origin)
    return _result("verified", origin)
