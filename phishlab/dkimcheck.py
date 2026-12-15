"""Optional DKIM check with dkimpy.

Two things live here:
  * verify_message(): check the DKIM-Signature on an .eml. The public key comes from a local
    folder of key files (used for my self-signed demo) or, if allowed, from live DNS.
  * make_demo(): generate a throwaway RSA key, sign a synthetic message as example.com, then
    make a second copy where one line of the body is changed after signing. The first must
    verify, the second must fail. The PRIVATE key is never saved to the repo.
"""
import base64
import json
from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage
from email.utils import format_datetime
from pathlib import Path

try:
    import dkim as _dkim
except ImportError:                                   # dkimpy not installed: skip gracefully
    _dkim = None

SELECTOR = "lab2026"
DOMAIN = "example.com"


def available() -> bool:
    return _dkim is not None


def _key_name(selector: str, domain: str) -> str:
    return "%s._domainkey.%s" % (selector, domain)


def _dns_from_dir(keydir: Path, allow_live: bool, state: dict):
    def dnsfunc(name, timeout=5):
        if isinstance(name, bytes):
            name = name.decode()
        f = keydir / (name.rstrip(".") + ".txt") if keydir else None
        if f and f.exists():
            state["key_found"] = True
            return f.read_text().strip().encode()
        if allow_live:
            from dkim.dnsplug import get_txt
            rec = get_txt(name, timeout)
            state["key_found"] = rec is not None
            return rec
        state["missing"] = name.rstrip(".")
        return None
    return dnsfunc


def verify_message(raw: bytes, keydir=None, allow_live: bool = False) -> dict:
    """Return {status: pass|fail|skipped, detail: str}."""
    if not available():
        return {"status": "skipped", "detail": "dkimpy is not installed"}
    if b"\nDKIM-Signature:" not in b"\n" + raw.replace(b"\r\n", b"\n"):
        return {"status": "skipped", "detail": "no DKIM-Signature header in the message"}
    state = {}
    try:
        ok = _dkim.verify(raw, dnsfunc=_dns_from_dir(Path(keydir) if keydir else None, allow_live, state))
    except Exception as exc:                          # network errors, malformed keys, ...
        return {"status": "skipped", "detail": "could not verify: %s" % type(exc).__name__}
    if not ok and not state.get("key_found"):
        return {"status": "skipped", "detail": "no public key available for %s (sample is synthetic, so none is published)" % state.get("missing", "the selector")}
    return {"status": "pass" if ok else "fail",
            "detail": "signature verified" if ok else "signature did not verify with the public key (body or signed headers were changed)"}


def _message(body: str) -> bytes:
    m = EmailMessage(policy=policy.SMTP)
    m["From"] = "Priya Raman <priya.raman@example.com>"
    m["To"] = "Jordan Lee <jordan.lee@example.com>"
    m["Subject"] = "Q4 vendor payment confirmation"
    m["Date"] = format_datetime(datetime(2026, 12, 11, 9, 30, tzinfo=timezone.utc))
    m["Message-ID"] = "<dkimdemo-1@mail.example.com>"
    m["X-Synthetic-Sample"] = "true; DKIM demo, self-signed with a throwaway key"
    m.set_content(body)
    return m.as_bytes()


def make_demo(out_dir) -> dict:
    """Create samples/dkim/*.eml, the public key record and a small JSON result."""
    if not available():
        return {"status": "skipped", "detail": "dkimpy is not installed"}
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                 serialization.NoEncryption())
    pub_der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    record = "v=DKIM1; k=rsa; p=" + base64.b64encode(pub_der).decode()
    (out / (_key_name(SELECTOR, DOMAIN) + ".txt")).write_text(record + "\n")

    good_body = ("Hi Jordan,\n\nConfirming the Q4 vendor payment of $4,200 to Bluepeak Logistics. "
                 "Bank details are unchanged and on file.\n\nPriya\n\n"
                 "[SYNTHETIC SAMPLE for a security-training lab. Not a real message.]\n")
    original = _message(good_body)
    sig = _dkim.sign(original, SELECTOR.encode(), DOMAIN.encode(), priv_pem,
                     include_headers=[b"from", b"to", b"subject", b"date"])
    signed = sig + original
    tampered_body = good_body.replace("Bank details are unchanged and on file.",
                                      "Our bank details have changed. Send the payment to the new account below.")
    tampered = sig + _message(tampered_body)          # same signature, different body

    results = {}
    for name, blob in (("12_dkim_signed_ok", signed), ("13_dkim_body_tampered", tampered)):
        res = verify_message(blob, keydir=out)
        results[name] = res
        auth = "mx.example.com; spf=pass (domain of priya.raman@example.com designates 10.20.1.5 as permitted sender) smtp.mailfrom=example.com; dkim=%s header.d=example.com header.s=%s; dmarc=pass (p=REJECT) header.from=example.com" % (
            "pass" if res["status"] == "pass" else "fail", SELECTOR)
        (out / (name + ".eml")).write_bytes(
            b"Return-Path: <priya.raman@example.com>\r\n"
            b"Received: from laptop-priya.example.com ([10.20.4.30]) by mx.example.com with ESMTPS id lab0001; "
            + format_datetime(datetime(2026, 12, 11, 9, 30, 4, tzinfo=timezone.utc)).encode() + b"\r\n"
            b"Authentication-Results: " + auth.encode() + b"\r\n" + blob)
    (out / "dkim_demo_result.json").write_text(json.dumps(
        {"selector": SELECTOR, "domain": DOMAIN, "key_bits": 2048, "results": results,
         "note": "Throwaway key generated on the box. The private key was discarded and is not in this repo."}, indent=2) + "\n")
    return results
