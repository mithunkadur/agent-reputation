"""Make a key for a reporter. Give the key to them; put only the hash in REPORTERS."""
import hashlib
import secrets

key = "rk_" + secrets.token_urlsafe(32)
print("key (give to the reporter, shown once):", key)
print("key_sha256 (put in REPORTERS):", hashlib.sha256(key.encode()).hexdigest())
