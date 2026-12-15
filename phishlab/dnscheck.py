"""Optional live DNS lookups of SPF and DMARC records for the sender domains (dnspython).

If dnspython is missing or the machine is offline, every function returns status 'skipped' and the
rest of the tool carries on. Nothing in the main analysis depends on this module.
"""
import re

try:
    import dns.exception
    import dns.resolver
except ImportError:                                   # dnspython not installed
    dns = None


def available() -> bool:
    return dns is not None


def make_resolver(timeout: float = 3.0):
    r = dns.resolver.Resolver()
    r.lifetime = timeout
    r.timeout = timeout
    return r


def is_online(resolver=None) -> bool:
    """Ask for something that always exists. Any failure means 'treat as offline'."""
    if not available():
        return False
    try:
        (resolver or make_resolver()).resolve("example.com", "A")
        return True
    except Exception:
        return False


CANARY = "gmail.com"      # a domain that certainly publishes an SPF record


def txt_works(resolver=None) -> bool:
    """Some networks answer A queries but not TXT ones. Check with a domain that must have SPF."""
    st, txts = _txt(resolver or make_resolver(), CANARY)
    return st == "ok" and any(t.lower().startswith("v=spf1") for t in txts)


def _txt(resolver, name):
    """Return (status, [strings]) where status is ok | nxdomain | no_record | error."""
    try:
        answers = resolver.resolve(name, "TXT")
    except dns.resolver.NXDOMAIN:
        return "nxdomain", []
    except dns.resolver.NoAnswer:
        return "no_record", []
    except Exception as exc:
        return "error:" + type(exc).__name__, []
    return "ok", ["".join(s.decode() if isinstance(s, bytes) else s for s in r.strings) for r in answers]


def analyze_spf(record: str) -> dict:
    issues = []
    m = re.search(r"\s([+\-~?]?)all\b", " " + record)
    qualifier = m.group(1) if m else None
    if qualifier is None:
        issues.append("no 'all' mechanism at the end: unlisted senders are not told to fail")
    elif qualifier in ("", "+"):
        issues.append("+all lets ANY server send as this domain")
    elif qualifier == "?":
        issues.append("?all is neutral: no protection")
    elif qualifier == "~":
        issues.append("~all is softfail: unlisted senders are only marked, not rejected")
    includes = len(re.findall(r"\b(include|a|mx|ptr|exists|redirect)[:=]?", record))
    if includes > 10:
        issues.append("more than 10 DNS-lookup mechanisms: SPF will return permerror")
    return {"record": record, "all": (qualifier or "") + "all" if m else None, "issues": issues}


def analyze_dmarc(record: str) -> dict:
    tags = {k.strip(): v.strip() for k, v in (t.split("=", 1) for t in record.split(";") if "=" in t)}
    issues = []
    policy = tags.get("p", "").lower()
    if policy == "none":
        issues.append("p=none only monitors: spoofed mail is still delivered")
    elif policy not in ("quarantine", "reject"):
        issues.append("no valid p= policy")
    if "rua" not in tags:
        issues.append("no rua= address, so no aggregate reports")
    if tags.get("pct", "100") != "100":
        issues.append("pct=%s: only part of the mail is covered" % tags.get("pct"))
    return {"record": record, "policy": policy, "pct": tags.get("pct", "100"), "rua": tags.get("rua", ""), "issues": issues}


def lookup_domain(domain: str, resolver=None) -> dict:
    """SPF + DMARC for one domain."""
    out = {"domain": domain, "status": "ok", "spf": None, "dmarc": None}
    if not available():
        out["status"] = "skipped (dnspython not installed)"
        return out
    resolver = resolver or make_resolver()
    st, txts = _txt(resolver, domain)
    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    out["spf"] = analyze_spf(spf[0]) if spf else {"record": None, "status": st if st != "ok" else "no_spf_record", "issues": ["no SPF record published"]}
    st, txts = _txt(resolver, "_dmarc." + domain)
    dm = [t for t in txts if t.lower().startswith("v=dmarc1")]
    out["dmarc"] = analyze_dmarc(dm[0]) if dm else {"record": None, "status": st if st != "ok" else "no_dmarc_record", "issues": ["no DMARC record published"]}
    return out


def lookup_many(domains) -> dict:
    """Look up many domains. Returns {'status': ..., 'domains': {...}}."""
    if not available():
        return {"status": "skipped: dnspython is not installed", "domains": {}}
    resolver = make_resolver()
    if not is_online(resolver):
        return {"status": "skipped: no working DNS (offline)", "domains": {}}
    if not txt_works(resolver):
        return {"status": "skipped: this network answers A lookups but not TXT lookups (canary %s had no SPF record), so results would be wrong" % CANARY,
                "domains": {}}
    return {"status": "ok", "domains": {d: lookup_domain(d, resolver) for d in sorted(set(domains)) if d}}
