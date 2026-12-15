"""Small helpers: hashing, domain handling and defanging."""
import hashlib
import re

# A tiny public suffix list. The real one has thousands of entries; this is enough for the lab.
MULTI_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.jp", "co.in",
                  "com.br", "co.za", "com.mx", "co.nz", "com.sg", "com.tr"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def to_unicode_host(host: str) -> str:
    """Turn xn-- (punycode) labels back into the characters a person would see."""
    host = (host or "").strip(".").lower()
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return host


def to_ascii_host(host: str) -> str:
    host = (host or "").strip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return host


def registered_domain(host: str) -> str:
    """Rough 'organisational domain': last two labels (three for suffixes like co.uk)."""
    parts = [p for p in (host or "").lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def registered_label(host: str) -> str:
    """The name part of the registered domain: 'paypal' for 'www.paypal.com'."""
    reg = registered_domain(host).split(".")
    if len(reg) >= 3 and ".".join(reg[-2:]) in MULTI_SUFFIXES:
        return reg[-3]
    return reg[0] if len(reg) == 1 else reg[-2]


def tld(host: str) -> str:
    return (host or "").rsplit(".", 1)[-1].lower()


def same_org(a: str, b: str) -> bool:
    """Relaxed alignment: two hosts belong to the same organisational domain."""
    return bool(a and b) and registered_domain(a) == registered_domain(b)


IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def is_ip(host: str) -> bool:
    return bool(IPV4_RE.match(host or "")) or (":" in (host or "") and re.match(r"^[0-9a-fA-F:]+$", host))


def is_private_ip(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private or a.is_loopback or a.is_link_local


def defang_url(url: str) -> str:
    """hxxp://login[.]example[.]test/path : safe to paste into a ticket or chat."""
    out = re.sub(r"^http", "hxxp", url, flags=re.I)
    m = re.match(r"^(\w+://)([^/?#]*)(.*)$", out, flags=re.S)
    if m:
        scheme, authority, rest = m.groups()
        return scheme + authority.replace(".", "[.]").replace("@", "[@]") + rest
    return out.replace(".", "[.]")


def defang_domain(domain: str) -> str:
    return (domain or "").replace(".", "[.]")


def defang_email(addr: str) -> str:
    return (addr or "").replace("@", "[@]").replace(".", "[.]")


def defang_ip(ip: str) -> str:
    return (ip or "").replace(".", "[.]")
