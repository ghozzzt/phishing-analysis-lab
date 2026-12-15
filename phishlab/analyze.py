"""The detection rules and the weighted risk score.

Each rule looks at one ParsedEmail and returns zero or more Finding objects. A finding has a
number of points (positive = more suspicious, negative = a good sign). The score is the sum,
clamped to 0-100, and the verdict comes from two thresholds in config.py.
"""
import re
from dataclasses import dataclass, field, asdict
from typing import List

from . import config as C
from .lookalike import check_domain
from .parser import ParsedEmail, userinfo_of
from .util import (defang_url, is_ip, is_private_ip, registered_domain, same_org, tld,
                   to_unicode_host)


@dataclass
class Finding:
    rule_id: str
    category: str          # authentication | identity | url | attachment | language | routing | credit
    points: int
    severity: str          # high | medium | low | info | good
    title: str
    detail: str
    evidence: list = field(default_factory=list)
    attack: list = field(default_factory=list)


@dataclass
class Analysis:
    email_id: str
    score: int
    verdict: str
    findings: List[Finding]
    auth: dict            # summarised SPF/DKIM/DMARC with alignment
    lookalikes: list
    language_hits: dict
    raw_points: int = 0
    dkim_local: dict = None


# ---------------------------------------------------------------- authentication
def summarise_auth(p: ParsedEmail) -> dict:
    """Work out SPF/DKIM/DMARC results and re-check the alignment myself."""
    out = {"trusted_header_found": False, "untrusted_headers": [], "spf": None, "dkim": None, "dmarc": None}
    for h in p.auth_headers:
        if h.authserv_id in C.TRUSTED_AUTHSERV:
            out["trusted_header_found"] = True
            for r in h.results:
                if r.method in ("spf", "dkim", "dmarc") and out[r.method] is None:
                    out[r.method] = r
        else:
            out["untrusted_headers"].append(h.authserv_id or "(empty)")
    spf, dkim, dmarc = out["spf"], out["dkim"], out["dmarc"]
    spf_domain = ""
    if spf:
        mf = spf.props.get("smtp.mailfrom", "") or spf.props.get("smtp.helo", "")
        spf_domain = mf.rsplit("@", 1)[-1].lower()
    out["spf_domain"] = spf_domain
    out["spf_aligned"] = bool(spf and spf.result == "pass" and same_org(spf_domain, p.from_domain))
    dkim_d = dkim.props.get("header.d", "").lower() if dkim else ""
    out["dkim_domain"] = dkim_d
    out["dkim_aligned"] = bool(dkim and dkim.result == "pass" and same_org(dkim_d, p.from_domain))
    # DMARC passes if SPF or DKIM passes AND is aligned
    out["dmarc_recomputed"] = "pass" if (out["spf_aligned"] or out["dkim_aligned"]) else "fail"
    out["dmarc_policy"] = ""
    if dmarc:
        m = re.search(r"\bp=(none|quarantine|reject)\b", dmarc.comment, re.I)
        out["dmarc_policy"] = m.group(1).lower() if m else ""
    out["dmarc_reported"] = dmarc.result if dmarc else "missing"
    out["spf_reported"] = spf.result if spf else "missing"
    out["dkim_reported"] = dkim.result if dkim else "missing"
    return out


def rule_authentication(p, auth) -> list:
    f = []
    ATT = ["T1672"]
    if not auth["trusted_header_found"]:
        f.append(Finding("AUTH_NO_RESULTS", "authentication", 8, "medium",
                         "No Authentication-Results from my gateway",
                         "I could not find results from a server I trust, so I cannot rely on any SPF/DKIM/DMARC verdict.",
                         [", ".join(auth["untrusted_headers"]) or "no header"], ATT))
    if auth["untrusted_headers"] and auth["trusted_header_found"]:
        f.append(Finding("AUTH_EXTRA_HEADER", "authentication", 12, "medium",
                         "Extra Authentication-Results header from an unknown server",
                         "Attackers can add their own 'dmarc=pass' header. Only the header from my own gateway counts.",
                         auth["untrusted_headers"], ATT))
    spf = auth["spf_reported"]
    spf_pts = {"fail": (15, "high"), "softfail": (8, "medium"), "permerror": (8, "medium"),
               "none": (5, "low"), "neutral": (4, "low"), "temperror": (3, "low")}
    if spf in spf_pts and auth["trusted_header_found"]:
        pts, sev = spf_pts[spf]
        f.append(Finding("AUTH_SPF_" + spf.upper(), "authentication", pts, sev, "SPF result: " + spf,
                         "The sending server is not authorised by the domain's SPF record (or there is no record).",
                         ["spf=%s smtp.mailfrom=%s" % (spf, auth["spf_domain"] or "?")], ATT))
    dk = auth["dkim_reported"]
    dk_pts = {"fail": (20, "high"), "none": (5, "low"), "neutral": (5, "low"), "policy": (5, "low"),
              "permerror": (6, "medium"), "temperror": (2, "low")}
    if dk in dk_pts and auth["trusted_header_found"]:
        pts, sev = dk_pts[dk]
        f.append(Finding("AUTH_DKIM_" + dk.upper(), "authentication", pts, sev, "DKIM result: " + dk,
                         "There is no valid signature that proves the message was not changed and came from the signing domain.",
                         ["dkim=%s" % dk], ATT))
    dm = auth["dmarc_reported"]
    if auth["trusted_header_found"]:
        if dm == "fail":
            pol = auth["dmarc_policy"] or "unknown policy"
            f.append(Finding("AUTH_DMARC_FAIL", "authentication", 25, "high", "DMARC result: fail",
                             "Neither SPF nor DKIM passed in alignment with the From domain (policy: %s)." % pol,
                             ["dmarc=fail p=%s" % pol], ATT))
        elif dm in ("none", "missing", "permerror", "temperror"):
            f.append(Finding("AUTH_DMARC_NONE", "authentication", 8, "low", "No DMARC result",
                             "The From domain has no DMARC policy I can evaluate, so spoofing it is not blocked.",
                             ["dmarc=%s" % dm], ATT))
        # does the header agree with my own alignment check?
        if dm == "pass" and auth["dmarc_recomputed"] == "fail":
            f.append(Finding("AUTH_DMARC_INCONSISTENT", "authentication", 20, "high",
                             "DMARC says pass but the alignment does not add up",
                             "Neither the SPF domain (%s) nor the DKIM domain (%s) matches the From domain (%s)." % (
                                 auth["spf_domain"] or "-", auth["dkim_domain"] or "-", p.from_domain),
                             ["header says pass, my check says fail"], ATT))
        elif dm == "pass" and not auth["spf_aligned"] and not auth["dkim_aligned"]:
            pass
        if auth["spf_reported"] == "pass" and auth["dkim_reported"] in ("fail", "none", "missing") \
                and not auth["spf_aligned"] and dm != "pass":
            f.append(Finding("AUTH_SPF_UNALIGNED", "authentication", 6, "low",
                             "SPF passed but for a different domain than From",
                             "SPF checked %s, not the visible From domain %s." % (auth["spf_domain"], p.from_domain),
                             [], ATT))
    # DKIM-Signature header says one domain but the result says another
    if p.dkim_signatures and auth["dkim"] and auth["dkim_domain"]:
        sig_domains = {s["d"] for s in p.dkim_signatures if s["d"]}
        if sig_domains and auth["dkim_domain"] not in sig_domains:
            f.append(Finding("AUTH_DKIM_DOMAIN_MISMATCH", "authentication", 8, "medium",
                             "DKIM result names a domain that is not in the signature",
                             "Signature d= %s but result header.d= %s." % (", ".join(sorted(sig_domains)), auth["dkim_domain"]),
                             [], ATT))
    return f


# ---------------------------------------------------------------- identity
def _display_brand(name: str):
    n = " " + re.sub(r"[^a-z0-9 ]", " ", name.lower()) + " "
    n = re.sub(r"\s+", " ", n)
    for kw, dom in C.BRAND_NAMES.items():
        if " %s " % kw in n or re.search(r"\b%s\w*\b" % re.escape(kw), n):
            return kw, dom
    return None, None


def rule_identity(p: ParsedEmail, auth) -> tuple:
    f, lookalikes = [], []
    fd = to_unicode_host(p.from_domain)
    # Reply-To
    for d in p.reply_to_domains:
        if p.from_domain and not same_org(d, p.from_domain):
            f.append(Finding("ID_REPLYTO_MISMATCH", "identity", 12, "medium", "Reply-To goes to a different domain",
                             "Replies would not go back to the sender's domain. This is typical in BEC and invoice fraud.",
                             ["From: %s | Reply-To: %s" % (p.from_addr, ", ".join(p.reply_to))], ["T1656"]))
            break
    # Return-Path
    if p.return_path_domain and p.from_domain and not same_org(p.return_path_domain, p.from_domain):
        legit_third_party = auth["dkim_aligned"]           # mailing services do this, but they sign with the brand's key
        if legit_third_party:
            f.append(Finding("ID_RETURNPATH_THIRDPARTY", "identity", 0, "info",
                             "Return-Path differs from From, but DKIM is aligned",
                             "Normal for a mailing service sending on behalf of %s." % p.from_domain,
                             ["Return-Path: %s" % p.return_path], []))
        else:
            f.append(Finding("ID_RETURNPATH_MISMATCH", "identity", 8, "medium", "Return-Path differs from From",
                             "The envelope sender (%s) is not the domain shown to the reader (%s)." % (
                                 p.return_path_domain, p.from_domain), ["Return-Path: %s" % p.return_path], ["T1672"]))
    # Message-ID domain
    if p.message_id_domain and p.from_domain and not same_org(p.message_id_domain, p.from_domain) \
            and not auth["dkim_aligned"]:
        f.append(Finding("ID_MSGID_MISMATCH", "identity", 4, "low", "Message-ID domain differs from From",
                         "The software that made the message is not on the From domain.", [p.message_id], []))
    # display name pretends to be a brand
    kw, brand_dom = _display_brand(p.from_name)
    if kw and not same_org(p.from_domain, brand_dom):
        f.append(Finding("ID_DISPLAY_NAME_BRAND", "identity", 20, "high", "Display name claims a brand the domain doesn't own",
                         "The name says '%s' but the address is on %s, not %s." % (p.from_name, p.from_domain, brand_dom),
                         ["From: %s <%s>" % (p.from_name, p.from_addr)], ["T1656"]))
    # display name is one of my executives
    low_name = p.from_name.lower()
    for name, title in C.EXECUTIVES.items():
        if name in low_name and not any(same_org(p.from_domain, d) for d in C.PROTECTED_DOMAINS):
            f.append(Finding("ID_EXEC_IMPERSONATION", "identity", 22, "high", "Display name matches an executive (%s)" % title,
                             "'%s' is on %s, not my organisation's domain. Classic CEO-fraud pattern." % (p.from_name, p.from_domain),
                             ["From: %s <%s>" % (p.from_name, p.from_addr)], ["T1656"]))
            break
    if p.from_domain in C.FREEMAIL_DOMAINS and (kw or any(n in low_name for n in C.EXECUTIVES)):
        f.append(Finding("ID_FREEMAIL_SENDER", "identity", 6, "low", "Sender uses a free mail account",
                         "Business or executive mail normally comes from the company's own domain.",
                         [p.from_addr], ["T1585.002"]))
    # lookalike domains for sender, return-path, reply-to
    seen = set()
    for label, dom in (("From", p.from_domain), ("Return-Path", p.return_path_domain)) + tuple(("Reply-To", d) for d in p.reply_to_domains):
        for hit in check_domain(dom) if dom else []:
            if (dom, hit.target) in seen:
                continue
            seen.add((dom, hit.target))
            lookalikes.append({"where": label, "domain": hit.domain, "target": hit.target,
                               "technique": hit.technique, "detail": hit.detail})
            f.append(Finding("ID_LOOKALIKE_SENDER", "identity", 30 if label == "From" else 15, "high",
                             "%s domain imitates %s" % (label, hit.target),
                             "%s: %s" % (hit.technique, hit.detail),
                             ["%s: %s" % (label, dom)], ["T1583.001", "T1656"]))
    return f, lookalikes


# ---------------------------------------------------------------- urls
def _display_domain(text: str):
    if "@" in text:
        return ""
    m = re.search(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})", text.lower())
    return m.group(1) if m else ""


def rule_urls(p: ParsedEmail, lookalikes) -> list:
    f = []
    atts = ["T1566.002", "T1204.001"]
    mism, ip_urls, short, puny, userinfo, look, nonhttps, subdom, tldbad, forms, pixels = ([] for _ in range(11))
    for u in p.urls:
        if not u.host:
            continue
        shown = to_unicode_host(u.host)
        if u.source == "html-img":
            if u.display_text in ("1x1", "0x0"):
                pixels.append(u.url)
            continue
        if u.source == "html-form":
            forms.append(u.url)
        if u.source == "html-a" and u.display_text:
            dd = _display_domain(u.display_text)
            if dd and not same_org(dd, u.host):
                mism.append("shows '%s' but goes to %s" % (u.display_text, defang_url(u.url)))
        if is_ip(u.host):
            ip_urls.append(u.url)
        if u.host in C.URL_SHORTENERS:
            short.append(u.url)
        if "xn--" in u.host:
            puny.append(u.url)
        if userinfo_of(u.url):
            userinfo.append(u.url)
        for hit in check_domain(u.host):
            look.append("%s imitates %s (%s)" % (defang_url(u.url), hit.target, hit.technique))
            lookalikes.append({"where": "URL", "domain": u.host, "target": hit.target,
                               "technique": hit.technique, "detail": hit.detail})
        if u.url.lower().startswith("http://") and re.search(r"login|signin|verify|account|secure|password", u.url, re.I):
            nonhttps.append(u.url)
        if len(shown.split(".")) >= 5:
            subdom.append(u.url)
        if tld(u.host) in C.SUSPICIOUS_TLDS:
            tldbad.append(u.url)
    D = lambda lst: [defang_url(x) for x in lst]
    if mism:
        f.append(Finding("URL_DISPLAY_MISMATCH", "url", 25, "high", "Link text shows one site, the link goes to another",
                         "%d link(s) where the text a person reads is a different domain from the real href." % len(mism), mism, atts))
    if look:
        f.append(Finding("URL_LOOKALIKE", "url", 28, "high", "Link goes to a lookalike domain", "; ".join(look[:3]), look, atts + ["T1583.001"]))
    if ip_urls:
        f.append(Finding("URL_IP_LITERAL", "url", 15, "high", "Link uses a raw IP address instead of a domain",
                         "Real companies almost never send people to an IP address.", D(ip_urls), atts))
    if userinfo:
        f.append(Finding("URL_USERINFO", "url", 20, "high", "Link hides its real host behind user@host",
                         "Everything before the @ is ignored by the browser. The real host comes after it.", D(userinfo), atts))
    if puny:
        f.append(Finding("URL_PUNYCODE", "url", 12, "medium", "Link host is internationalised (punycode)",
                         "xn-- hosts can hide look-alike characters.", D(puny), atts))
    if short:
        f.append(Finding("URL_SHORTENER", "url", 8, "medium", "Link uses a URL shortener",
                         "The destination is hidden until clicked. Expand it in a sandbox before trusting it.", D(short), atts))
    if nonhttps:
        f.append(Finding("URL_HTTP_LOGIN", "url", 6, "low", "Login-style link without HTTPS",
                         "A sign-in or verify page over plain http is a red flag.", D(nonhttps), atts))
    if subdom:
        f.append(Finding("URL_MANY_SUBDOMAINS", "url", 4, "low", "Link has a very long host name", "Many labels can push the real domain out of view.", D(subdom), atts))
    if tldbad:
        f.append(Finding("URL_RISKY_TLD", "url", 5, "low", "Link on a top-level domain that is often abused", "", D(tldbad), atts))
    if forms:
        f.append(Finding("URL_FORM_ACTION", "url", 15, "high", "Email body contains a form that posts to a web address",
                         "Forms inside an email are unusual and often steal what you type.", D(forms), ["T1566.002", "T1598.003"]))
    if pixels:
        f.append(Finding("URL_TRACKING_PIXEL", "url", 2, "low", "Tracking pixel (1x1 image)", "Tells the sender that I opened the mail.", D(pixels), []))
    return f


# ---------------------------------------------------------------- attachments
def rule_attachments(p: ParsedEmail) -> list:
    f = []
    for a in p.attachments:
        name = a.filename.lower()
        parts = name.split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        atts = ["T1566.001", "T1204.002"]
        ev = ["%s sha256=%s" % (a.filename, a.sha256)]
        if len(parts) >= 3 and ext in C.RISKY_EXTENSIONS and parts[-2] in (C.DOC_EXTENSIONS | {"doc", "xls"}):
            f.append(Finding("ATT_DOUBLE_EXTENSION", "attachment", 20, "high", "Double file extension",
                             "'%s' looks like a %s file but really ends in .%s." % (a.filename, parts[-2], ext), ev, atts + ["T1036.007"]))
        if ext in C.RISKY_EXTENSIONS:
            pts = 30 if ext in ("docm", "xlsm", "pptm", "dotm", "exe", "scr", "js", "vbs", "ps1", "lnk", "iso", "hta", "bat", "cmd", "jar", "msi") else 12
            extra = ["T1027.006"] if ext in ("html", "htm", "svg") else []
            f.append(Finding("ATT_RISKY_EXTENSION", "attachment", pts, "high" if pts >= 20 else "medium",
                             "Risky attachment type: .%s" % ext, "%s" % C.RISKY_EXTENSIONS[ext], ev, atts + extra))
        elif ext in C.ARCHIVE_EXTENSIONS:
            f.append(Finding("ATT_ARCHIVE", "attachment", 8, "medium", "Archive attachment",
                             "Archives can hide what is inside from the mail scanner.", ev, atts))
        expected = {"pdf": "pdf", "png": "png", "jpg": "jpeg", "jpeg": "jpeg", "gif": "gif", "docx": "zip/ooxml",
                    "xlsx": "zip/ooxml", "docm": "zip/ooxml", "zip": "zip/ooxml"}
        if ext in expected and a.magic != expected[ext] and not (ext == "zip" and a.magic == "zip/ooxml"):
            f.append(Finding("ATT_TYPE_MISMATCH", "attachment", 12, "high", "File content doesn't match its extension",
                             ".%s file, but the first bytes say '%s'." % (ext, a.magic), ev, atts + ["T1036.007"]))
        if a.magic == "windows-executable" and ext != "exe":
            f.append(Finding("ATT_DISGUISED_EXE", "attachment", 25, "high", "Windows program disguised as another file",
                             "The bytes start with MZ.", ev, atts + ["T1036.007"]))
        if a.magic == "html" and re.search(r"type=.?password|<form", a.text_sample, re.I):
            f.append(Finding("ATT_HTML_LOGIN_FORM", "attachment", 25, "high", "HTML attachment contains a login form",
                             "An offline fake login page: the attachment is the phishing site.", ev, ["T1566.001", "T1027.006", "T1598.003"]))
    return f


# ---------------------------------------------------------------- language
def scan_language(text: str) -> dict:
    hits = {}
    for cat, patterns in C.LEXICON.items():
        found = []
        for pat in patterns:
            for m in re.finditer(pat, text, re.I):
                phrase = m.group(0).lower()
                if phrase not in found:
                    found.append(phrase)
        if found:
            hits[cat] = found
    return hits


def rule_language(p: ParsedEmail) -> tuple:
    hits = scan_language(p.subject + "\n" + p.body_text)
    f, total = [], 0
    for cat, phrases in hits.items():
        per, cap = C.LANGUAGE_WEIGHTS[cat]
        pts = min(cap, per * len(phrases))
        total += pts
        f.append((cat, pts, phrases))
    out = []
    remaining = C.LANGUAGE_TOTAL_CAP
    attack_by_cat = {"credential": ["T1598.003"], "financial": ["T1656"], "secrecy": ["T1656"],
                     "urgency": [], "lure": ["T1204.001"]}
    sev = {"urgency": "medium", "credential": "high", "financial": "medium", "secrecy": "high", "lure": "medium"}
    titles = {"urgency": "Pressure / urgency wording", "credential": "Asks for credentials or account details",
              "financial": "Money or payment wording", "secrecy": "Secrecy / availability pressure (BEC pattern)",
              "lure": "Lure wording (enable content, claim reward ...)"}
    for cat, pts, phrases in f:
        pts = min(pts, remaining)
        remaining -= pts
        if pts:
            out.append(Finding("LANG_" + cat.upper(), "language", pts, sev[cat], titles[cat],
                               "Matched %d phrase(s)." % len(phrases), phrases, attack_by_cat[cat]))
    return out, hits


# ---------------------------------------------------------------- routing and misc
def rule_routing(p: ParsedEmail) -> list:
    f = []
    prev = None
    for hop in p.hops:
        if prev and hop.timestamp and prev.timestamp and hop.timestamp < prev.timestamp:
            f.append(Finding("RCV_TIME_ORDER", "routing", 6, "medium", "Received timestamps go backwards",
                             "Hop %d is dated before hop %d. A forged or badly faked Received header." % (hop.index, prev.index),
                             [prev.raw[:90], hop.raw[:90]], ["T1672"]))
            break
        prev = hop
    big = [h for h in p.hops if h.delay_s and h.delay_s > 6 * 3600]
    if big:
        f.append(Finding("RCV_LONG_DELAY", "routing", 3, "low", "A hop took more than 6 hours",
                         "Hop %d waited %.1f hours. Can mean a queued bulk run or a replayed message." % (big[0].index, big[0].delay_s / 3600), [], []))
    externals = [h for h in p.hops if h.from_ip and not is_private_ip(h.from_ip)]
    if not p.message_id:
        f.append(Finding("HDR_NO_MESSAGE_ID", "routing", 4, "low", "No Message-ID header", "Real mail software always adds one.", [], []))
    if not p.date:
        f.append(Finding("HDR_NO_DATE", "routing", 3, "low", "No Date header", "", [], []))
    return f


def rule_credits(p: ParsedEmail, auth, findings) -> list:
    credits = []
    bad = any(x.rule_id in ("ID_LOOKALIKE_SENDER", "ID_EXEC_IMPERSONATION", "ID_DISPLAY_NAME_BRAND", "ID_FREEMAIL_SENDER")
              for x in findings)
    if not bad and auth["trusted_header_found"]:
        if auth["dmarc_reported"] == "pass" and auth["dmarc_recomputed"] == "pass" and auth["dkim_reported"] != "fail":
            credits.append(Finding("OK_DMARC_ALIGNED", "credit", -10, "good", "DMARC pass with aligned SPF or DKIM",
                                   "The From domain's owner vouches for this message.", [], []))
        if auth["dkim_aligned"]:
            credits.append(Finding("OK_DKIM_ALIGNED", "credit", -5, "good", "Aligned DKIM signature",
                                   "Signed by %s." % auth["dkim_domain"], [], []))
        if any(same_org(p.from_domain, d) for d in C.PROTECTED_DOMAINS) and auth["dmarc_reported"] == "pass":
            credits.append(Finding("OK_INTERNAL_SENDER", "credit", -5, "good", "Authenticated sender on my own domain", "", [], []))
    if p.list_unsubscribe and not bad:
        credits.append(Finding("OK_LIST_UNSUBSCRIBE", "credit", -2, "good", "Has a List-Unsubscribe header",
                               "Bulk senders that follow the rules add one. Attackers rarely bother.", [], []))
    return credits


# ---------------------------------------------------------------- main
def verdict_for(score: int) -> str:
    if score >= C.PHISHING_THRESHOLD:
        return "phishing"
    if score >= C.SUSPICIOUS_THRESHOLD:
        return "suspicious"
    return "likely legit"


def analyze(p: ParsedEmail, dkim_local=None) -> Analysis:
    auth = summarise_auth(p)
    findings = []
    findings += rule_authentication(p, auth)
    id_findings, lookalikes = rule_identity(p, auth)
    findings += id_findings
    findings += rule_urls(p, lookalikes)
    findings += rule_attachments(p)
    lang_findings, lang_hits = rule_language(p)
    findings += lang_findings
    findings += rule_routing(p)
    if dkim_local and dkim_local.get("status") == "fail":
        findings.append(Finding("AUTH_DKIM_LOCAL_FAIL", "authentication", 15, "high",
                                "My own DKIM re-check also fails",
                                "dkimpy could not verify the signature with the published key. The message may have been changed after it was signed.",
                                [dkim_local.get("detail", "")], ["T1672"]))
    findings += rule_credits(p, auth, findings)
    raw = sum(x.points for x in findings)
    score = max(0, min(100, raw))
    return Analysis(email_id=p.email_id, score=score, verdict=verdict_for(score), findings=findings, auth=_plain_auth(auth),
                    lookalikes=lookalikes, language_hits=lang_hits, raw_points=raw, dkim_local=dkim_local)


def _plain_auth(a: dict) -> dict:
    return {k: (v if not hasattr(v, "result") else {"result": v.result, "props": v.props, "comment": v.comment})
            for k, v in a.items()}
