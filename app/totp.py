"""RFC 6238 TOTP. Takes a base32 secret, or an otpauth://totp/... URI (its digits/period/algorithm are honoured)."""
import base64
import hashlib
import hmac
import struct
import time
from urllib.parse import parse_qs, urlparse


def parse(secret):
    secret = secret.strip()
    params = {"digits": 6, "period": 30, "algorithm": "SHA1"}
    if secret.lower().startswith("otpauth://"):
        q = {k: v[0] for k, v in parse_qs(urlparse(secret).query).items()}
        secret = q.get("secret", "")
        params["digits"] = int(q.get("digits", 6))
        params["period"] = int(q.get("period", 30))
        params["algorithm"] = q.get("algorithm", "SHA1").upper()
    s = secret.replace(" ", "").replace("-", "").upper()
    s += "=" * (-len(s) % 8)
    key = base64.b32decode(s)
    if not key:
        raise ValueError("empty TOTP secret")
    return key, params


def now(secret, t=None):
    """Return (current code, seconds left, period)."""
    key, p = parse(secret)
    t = time.time() if t is None else t
    counter = int(t // p["period"])
    digest = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, p["algorithm"].lower())).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** p["digits"])
    return str(code).zfill(p["digits"]), p["period"] - int(t % p["period"]), p["period"]
