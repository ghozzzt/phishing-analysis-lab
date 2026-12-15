"""Turn analysis results into files: per-email markdown reports, a summary, IOC lists and charts."""
import csv
import json
from collections import Counter, OrderedDict
from pathlib import Path

from . import config as C
from .mitre import TECHNIQUES, describe
from .util import defang_domain, defang_email, defang_ip, defang_url, is_ip, is_private_ip, registered_domain

VERDICT_COLORS = {"phishing": "#c0392b", "suspicious": "#e6a117", "likely legit": "#2e8b57"}
CATEGORIES = ["authentication", "identity", "url", "attachment", "language", "routing"]


def defang_text(text) -> str:
    """Defang any URL that appears inside a piece of text (such as the link text a victim sees)."""
    import re
    return re.sub(r"https?://[^\s<>]+", lambda m: defang_url(m.group(0)), str(text))


def md(text) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


# ---------------------------------------------------------------- IOCs
def collect_iocs(results, raw: bool = False):
    """IOCs from emails that are NOT likely legit (so nobody blocks a good sender by accident)."""
    rows, seen = [], set()

    def add(kind, value, email_id, verdict, score, context):
        key = (kind, value)
        if key in seen:
            return
        seen.add(key)
        row = {"type": kind, "indicator": value, "source_email": email_id, "verdict": verdict,
               "risk_score": score, "context": context}
        rows.append(row)

    for p, a, _ in results:
        if a.verdict == "likely legit":
            continue
        v, s, e = a.verdict, a.score, p.email_id
        fn = (lambda x, f: x) if raw else (lambda x, f: f(x))
        for label, dom in (("From domain", p.from_domain), ("Return-Path domain", p.return_path_domain)):
            # never list my own domain or a shared free-mail provider as a domain to block (block the address instead)
            if dom and registered_domain(dom) not in C.PROTECTED_DOMAINS and dom not in C.FREEMAIL_DOMAINS:
                add("domain", fn(dom, defang_domain), e, v, s, label)
        for d in p.reply_to_domains:
            if registered_domain(d) not in C.PROTECTED_DOMAINS and d not in C.FREEMAIL_DOMAINS:
                add("domain", fn(d, defang_domain), e, v, s, "Reply-To domain")
        if p.from_addr and p.from_domain not in C.PROTECTED_DOMAINS:
            add("email", fn(p.from_addr, defang_email), e, v, s, "From address")
        for r in p.reply_to:
            add("email", fn(r, defang_email), e, v, s, "Reply-To address")
        for u in p.urls:
            if u.source == "html-img" and u.display_text not in ("1x1", "0x0"):
                continue
            add("url", fn(u.url, defang_url), e, v, s, "link in body (%s)" % u.source)
            if u.host and not is_ip(u.host) and u.host not in C.URL_SHORTENERS:
                add("domain", fn(u.host, defang_domain), e, v, s, "link host")
            elif u.host:
                add("ip", fn(u.host, defang_ip), e, v, s, "link points at an IP")
        if p.hops:
            first = p.hops[0]
            if first.from_ip and not is_private_ip(first.from_ip):
                add("ip", fn(first.from_ip, defang_ip), e, v, s, "earliest Received hop (can be forged)")
        for att in p.attachments:
            add("sha256", att.sha256, e, v, s, "attachment " + att.filename)
            add("filename", att.filename, e, v, s, "attachment name")
    return rows


def write_iocs(results, out_dir, raw=False):
    out = Path(out_dir)
    rows = collect_iocs(results, raw=raw)
    with open(out / "iocs.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["type", "indicator", "source_email", "verdict", "risk_score", "context"])
        w.writeheader()
        w.writerows(rows)
    (out / "iocs.json").write_text(json.dumps({
        "note": "SYNTHETIC lab data. Indicators come from emails judged phishing or suspicious. URLs, domains, IPs and addresses are defanged." if not raw else "SYNTHETIC lab data (raw indicators).",
        "count": len(rows), "iocs": rows}, indent=2) + "\n")
    return rows


# ---------------------------------------------------------------- per-email report
def actions_for(p, a) -> list:
    ids = {f.rule_id for f in a.findings}
    acts = []
    if a.verdict == "likely legit":
        return ["Close as benign. No blocking needed.",
                "If a user reported it, thank them and tell them why it is fine (aligned authentication, expected content)."]
    acts.append("**Contain:** pull the message from all mailboxes (search by sender, subject and message-id) and quarantine it.")
    if any(i.startswith("URL_") or i == "ID_LOOKALIKE_SENDER" for i in ids):
        acts.append("**Block:** add the defanged domains and URLs in iocs.csv to the web proxy and DNS filter. Open the links only in a sandbox.")
    if p.attachments:
        acts.append("**Attachment:** search the SHA-256 on VirusTotal first (do not upload private files) and detonate in a sandbox before anyone opens it. Check endpoint logs for the file name and hash.")
    if "ID_EXEC_IMPERSONATION" in ids or "ID_REPLYTO_MISMATCH" in ids or "LANG_SECRECY" in ids:
        acts.append("**BEC check:** confirm any payment or gift-card request by phone using a number from the company directory, not from the email. Alert Finance.")
    if "ID_LOOKALIKE_SENDER" in ids or "URL_LOOKALIKE" in ids:
        acts.append("**Report the lookalike domain** to the registrar's abuse contact and the mail provider. Check whether my own domain has a strict DMARC policy.")
    if a.auth.get("dmarc_reported") == "pass" and a.verdict != "likely legit":
        acts.append("**Note:** SPF/DKIM/DMARC passed. Passing authentication only proves the sending domain; it does not prove the sender is honest. Consider a compromised or look-alike account.")
    acts.append("**Find out who was reached:** list every recipient, and check proxy and DNS logs for anyone who visited the links. If someone clicked or typed a password, reset it and revoke sessions.")
    acts.append("**Tell the user:** send the reporter a short thank-you and what to do next (see docs/PLAYBOOK.md).")
    if a.verdict == "suspicious":
        acts.insert(0, "**Escalate to a Tier 2 analyst** for a second opinion before closing. Suspicious means the evidence is mixed.")
    return acts


def write_email_report(p, a, out_dir, dns_info=None, dkim_local=None):
    lines = []
    A = lines.append
    A("# Triage report: %s" % p.email_id)
    A("")
    A("> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged." if p.synthetic else "> Real message: handle with care. URLs are defanged.")
    A("")
    A("## Verdict")
    A("")
    A("| | |")
    A("|---|---|")
    A("| **Verdict** | **%s** |" % a.verdict.upper())
    A("| **Risk score** | %d / 100 (raw %d) |" % (a.score, a.raw_points))
    A("| Thresholds | phishing at %d or more, suspicious at %d or more |" % (C.PHISHING_THRESHOLD, C.SUSPICIOUS_THRESHOLD))
    A("")
    A("## Who is it from?")
    A("")
    A("| Field | Value |")
    A("|---|---|")
    A("| Subject | %s |" % md(p.subject))
    A("| Date | %s |" % md(p.date))
    A("| From (display name) | %s |" % md(p.from_name or "(none)"))
    A("| From (address) | %s |" % md(defang_email(p.from_addr)))
    A("| Return-Path | %s |" % md(defang_email(p.return_path) or "(none)"))
    A("| Reply-To | %s |" % md(", ".join(defang_email(x) for x in p.reply_to) or "(none)"))
    A("| To | %s |" % md(", ".join(p.to)))
    A("| Message-ID | %s |" % md(p.message_id or "(none)"))
    A("")
    A("## Authentication (from my gateway: %s)" % ", ".join(sorted(C.TRUSTED_AUTHSERV)))
    A("")
    au = a.auth
    A("| Check | Reported result | Domain checked | Aligned with From? |")
    A("|---|---|---|---|")
    A("| SPF | %s | %s | %s |" % (au["spf_reported"], md(au["spf_domain"] or "-"), "yes" if au["spf_aligned"] else "no"))
    A("| DKIM | %s | %s | %s |" % (au["dkim_reported"], md(au["dkim_domain"] or "-"), "yes" if au["dkim_aligned"] else "no"))
    A("| DMARC | %s%s | %s | I re-computed: %s |" % (au["dmarc_reported"], (" (p=%s)" % au["dmarc_policy"]) if au["dmarc_policy"] else "",
                                                     md(defang_domain(p.from_domain)), au["dmarc_recomputed"]))
    if au["untrusted_headers"]:
        A("")
        A("**Extra Authentication-Results header(s) from untrusted server(s):** %s. Ignored." % ", ".join(md(x) for x in au["untrusted_headers"]))
    if p.received_spf:
        A("")
        A("Received-SPF header: %s" % md(p.received_spf))
    if dkim_local:
        A("")
        A("Local DKIM re-check (dkimpy, key from the local folder): **%s**. %s" % (dkim_local["status"], md(dkim_local["detail"])))
    A("")
    A("## Received chain (oldest first)")
    A("")
    A("Only the last hop was written by my own gateway. Earlier hops are claims by the sender and can be forged.")
    A("")
    A("| # | From host | From IP | By | Time | Delay | Trust |")
    A("|---|---|---|---|---|---|---|")
    for h in p.hops:
        delay = "-" if h.delay_s is None else ("%+.0f s" % h.delay_s if abs(h.delay_s) < 3600 else "%+.1f h" % (h.delay_s / 3600))
        A("| %d | %s | %s | %s | %s | %s | %s |" % (h.index, md(defang_domain(h.from_host)), md(defang_ip(h.from_ip)), md(defang_domain(h.by_host)),
                                                 h.timestamp.isoformat() if h.timestamp else "-", delay, "my gateway" if h.trusted else "claimed"))
    A("")
    A("## Links")
    A("")
    if p.urls:
        A("| Where | Text shown | Real destination (defanged) |")
        A("|---|---|---|")
        for u in p.urls:
            A("| %s | %s | %s |" % (u.source, md(defang_text(u.display_text) or "-"), md(defang_url(u.url))))
    else:
        A("No links found.")
    A("")
    A("## Attachments")
    A("")
    if p.attachments:
        A("| File | Type (header) | Real type (bytes) | Size | SHA-256 |")
        A("|---|---|---|---|---|")
        for x in p.attachments:
            A("| %s | %s | %s | %d B | %s |" % (md(x.filename), md(x.content_type), x.magic, x.size, x.sha256))
        A("")
        A("_These hashes are for harmless placeholder files made for this lab._" if p.synthetic else "")
    else:
        A("No attachments.")
    A("")
    A("## Lookalike / homoglyph domains")
    A("")
    if a.lookalikes:
        A("| Where | Domain (defanged) | Imitates | Technique |")
        A("|---|---|---|---|")
        seen = set()
        for l in a.lookalikes:
            k = (l["where"], l["domain"], l["target"])
            if k in seen:
                continue
            seen.add(k)
            A("| %s | %s | %s | %s |" % (l["where"], md(defang_domain(l["domain"])), md(l["target"]), md(l["technique"])))
    else:
        A("None found.")
    A("")
    A("## Language")
    A("")
    if a.language_hits:
        for cat, phrases in a.language_hits.items():
            A("- **%s:** %s" % (cat, ", ".join("'%s'" % md(x) for x in phrases)))
    else:
        A("No pressure, credential or payment wording found.")
    A("")
    A("## Findings and score")
    A("")
    A("| Points | Severity | Rule | What I found | ATT&CK |")
    A("|---:|---|---|---|---|")
    for f in sorted(a.findings, key=lambda x: -x.points):
        A("| %+d | %s | %s | %s | %s |" % (f.points, f.severity, f.rule_id, md(f.title + (". " + f.detail if f.detail else "")), ", ".join(f.attack) or "-"))
    A("")
    A("Total: **%d** raw points, clamped to 0-100 = **%d**." % (a.raw_points, a.score))
    A("")
    techs = sorted({t for f in a.findings if f.points > 0 for t in f.attack})
    A("## MITRE ATT&CK mapping")
    A("")
    if techs:
        for t in techs:
            A("- %s" % describe(t))
    else:
        A("No techniques mapped (nothing suspicious).")
    A("")
    if dns_info and dns_info.get("domains"):
        A("## Live DNS lookup (SPF / DMARC)")
        A("")
        mine = [d for d in dict.fromkeys([p.from_domain, p.return_path_domain]) if d in dns_info["domains"]]
        for d in mine:
            info = dns_info["domains"][d]
            spf, dm = info["spf"] or {}, info["dmarc"] or {}
            A("- **%s**" % md(defang_domain(d)))
            A("  - SPF: %s%s" % (md(spf.get("record") or "no record found"), (" (" + md("; ".join(spf.get("issues", []))) + ")") if spf.get("record") and spf.get("issues") else ""))
            A("  - DMARC: %s%s" % (md(dm.get("record") or "no record found"), (" (" + md("; ".join(dm.get("issues", []))) + ")") if dm.get("record") and dm.get("issues") else ""))
        A("")
        A("_Reserved domains such as .test and .invalid never have DNS records, so 'no record found' is expected for the synthetic samples._")
        A("")
    elif dns_info:
        A("## Live DNS lookup (SPF / DMARC)")
        A("")
        A("Skipped: %s" % md(dns_info.get("status", "not requested")))
        A("")
    A("## Recommended actions")
    A("")
    for i, act in enumerate(actions_for(p, a), 1):
        A("%d. %s" % (i, act))
    A("")
    path = Path(out_dir) / (p.email_id + ".md")
    path.write_text("\n".join(lines))
    return path


# ---------------------------------------------------------------- summary + evaluation
def technique_counts(results):
    cnt = Counter()
    for p, a, _ in results:
        for t in {t for f in a.findings if f.points > 0 for t in f.attack}:
            cnt[t] += 1
    return cnt


def write_summary(results, out_dir, manifest=None, dns_status=None):
    manifest = manifest or {}
    L = []
    A = L.append
    A("# Phishing triage summary")
    A("")
    A("All %d messages are SYNTHETIC samples (reserved domains, TEST-NET IPs, harmless placeholder attachments)." % len(results))
    A("")
    A("| Email | Scenario | Score | Verdict | Expected | Match |")
    A("|---|---|---:|---|---|---|")
    ok = tot = 0
    for p, a, _ in results:
        m = manifest.get(Path(p.path).name, {})
        exp = m.get("expected_verdict", "")
        match = ""
        if exp:
            tot += 1
            match = "yes" if exp == a.verdict else "NO"
            ok += exp == a.verdict
        A("| [%s](reports/%s.md) | %s | %d | %s | %s | %s |" % (p.email_id, p.email_id, md(m.get("scenario", "")), a.score, a.verdict, exp or "-", match))
    A("")
    if tot:
        A("**%d of %d verdicts match what I expected when I wrote the samples.**" % (ok, tot))
        A("")
        A("Honest note: I wrote these samples and I tuned the weights while building the tool, so this shows the rules work the way I designed them. It is not a measure of how it would do on real mail.")
        A("")
    A("## Verdicts by ground truth")
    A("")
    cm = Counter()
    for p, a, _ in results:
        m = manifest.get(Path(p.path).name)
        if m:
            cm[(m["ground_truth"], a.verdict)] += 1
    A("| Ground truth | phishing | suspicious | likely legit |")
    A("|---|---:|---:|---:|")
    for gt in OrderedDict.fromkeys(m["ground_truth"] for m in manifest.values()):
        A("| %s | %d | %d | %d |" % (gt, cm[(gt, "phishing")], cm[(gt, "suspicious")], cm[(gt, "likely legit")]))
    A("")
    A("## MITRE ATT&CK techniques seen")
    A("")
    A("| Technique | Name | Tactic | Emails |")
    A("|---|---|---|---:|")
    for t, n in sorted(technique_counts(results).items()):
        name, tactic = TECHNIQUES.get(t, ("?", "?"))
        A("| %s | %s | %s | %d |" % (t, name, tactic, n))
    A("")
    A("## Optional checks")
    A("")
    A("- Live DNS lookup (dnspython): %s" % (dns_status or "not requested (run with --dns)"))
    A("")
    (Path(out_dir) / "summary.md").write_text("\n".join(L))


# ---------------------------------------------------------------- charts
def write_charts(results, out_dir):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out = Path(out_dir)
    ids = [p.email_id for p, _, _ in results]
    scores = [a.score for _, a, _ in results]
    colors = [VERDICT_COLORS[a.verdict] for _, a, _ in results]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6.2), gridspec_kw={"width_ratios": [1.7, 1]})
    y = list(range(len(ids)))[::-1]
    ax1.barh(y, scores, color=colors)
    ax1.set_yticks(y)
    ax1.set_yticklabels(ids, fontsize=8)
    ax1.axvline(C.SUSPICIOUS_THRESHOLD, color="#555", ls="--", lw=1)
    ax1.axvline(C.PHISHING_THRESHOLD, color="#555", ls="--", lw=1)
    ax1.text(C.SUSPICIOUS_THRESHOLD, len(ids) - 0.35, " suspicious", fontsize=8, color="#555")
    ax1.text(C.PHISHING_THRESHOLD, len(ids) - 0.35, " phishing", fontsize=8, color="#555")
    for yi, s in zip(y, scores):
        ax1.text(s + 1, yi, str(s), va="center", fontsize=8)
    ax1.set_xlim(0, 112)
    ax1.set_ylim(-0.7, len(ids) + 0.2)
    ax1.set_xlabel("Risk score (0-100)")
    ax1.set_title("Risk score per sample email (synthetic data)")
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in VERDICT_COLORS.values()]
    ax1.legend(handles, VERDICT_COLORS.keys(), loc="lower right", fontsize=8)

    counts = technique_counts(results)
    items = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    labels = ["%s %s" % (t, TECHNIQUES.get(t, ("?",))[0].split(":")[-1].strip()) for t, _ in items]
    ax2.barh(range(len(items))[::-1], [n for _, n in items], color="#34495e")
    ax2.set_yticks(range(len(items))[::-1])
    ax2.set_yticklabels(labels, fontsize=8)
    ax2.set_xlabel("Emails with a finding mapped to the technique")
    ax2.set_title("MITRE ATT&CK techniques seen")
    ax2.xaxis.get_major_locator().set_params(integer=True)
    fig.tight_layout()
    fig.savefig(out / "risk_summary.png", dpi=140)
    plt.close(fig)

    # heatmap: points per category per email
    import numpy as np
    mat = np.zeros((len(ids), len(CATEGORIES) + 1))
    for i, (_, a, _) in enumerate(results):
        for f in a.findings:
            if f.category in CATEGORIES:
                mat[i, CATEGORIES.index(f.category)] += f.points
            elif f.category == "credit":
                mat[i, -1] += f.points
    fig, ax = plt.subplots(figsize=(8.5, 5.6))
    im = ax.imshow(mat, cmap="RdYlGn_r", aspect="auto", vmin=-15, vmax=45)
    ax.set_xticks(range(len(CATEGORIES) + 1))
    ax.set_xticklabels(CATEGORIES + ["good signs"], rotation=30, ha="right", fontsize=9)
    ax.set_yticks(range(len(ids)))
    ax.set_yticklabels(ids, fontsize=8)
    for i in range(mat.shape[0]):
        for j in range(mat.shape[1]):
            if mat[i, j]:
                ax.text(j, i, "%+d" % mat[i, j], ha="center", va="center", fontsize=8)
    ax.set_title("Where the points came from (per email, per category)")
    fig.colorbar(im, ax=ax, shrink=0.8, label="points")
    fig.tight_layout()
    fig.savefig(out / "findings_heatmap.png", dpi=140)
    plt.close(fig)
