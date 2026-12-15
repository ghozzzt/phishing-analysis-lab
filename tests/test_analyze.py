import pytest

from phishlab import config as C
from phishlab.analyze import analyze, scan_language, summarise_auth, verdict_for
from phishlab.generate_samples import specs

from .conftest import rule_ids

EXPECTED = {
    "01_phish_credential_harvest": "phishing",
    "02_phish_invoice_html_attachment": "phishing",
    "03_phish_bec_ceo_fraud": "phishing",
    "04_phish_lookalike_domain": "phishing",
    "05_phish_invoice_macro_vendor_compromise": "suspicious",
    "06_phish_idn_homoglyph": "phishing",
    "07_phish_parcel_ip_shortener": "phishing",
    "08_legit_internal_meeting": "likely legit",
    "09_legit_newsletter_esp": "likely legit",
    "10_legit_receipt_pdf": "likely legit",
    "11_borderline_promo_shortener": "suspicious",
}


@pytest.mark.parametrize("name,verdict", sorted(EXPECTED.items()))
def test_sample_verdicts(analyses, name, verdict):
    assert analyses[name].verdict == verdict, (name, analyses[name].score)


def test_no_false_positives_on_legit_mail(analyses):
    for name in ("08_legit_internal_meeting", "09_legit_newsletter_esp", "10_legit_receipt_pdf"):
        assert analyses[name].score < C.SUSPICIOUS_THRESHOLD
        assert not any(f.points >= 15 for f in analyses[name].findings), name


def test_every_phishing_sample_scores_at_least_suspicious(analyses):
    for name, a in analyses.items():
        if "_phish_" in name:
            assert a.score >= C.SUSPICIOUS_THRESHOLD, name


def test_credential_harvest_rules(analyses):
    ids = rule_ids(analyses["01_phish_credential_harvest"])
    assert {"URL_DISPLAY_MISMATCH", "URL_LOOKALIKE", "ID_DISPLAY_NAME_BRAND", "ID_LOOKALIKE_SENDER",
            "AUTH_DMARC_FAIL", "LANG_CREDENTIAL", "LANG_URGENCY"} <= ids


def test_invoice_attachment_rules(analyses):
    ids = rule_ids(analyses["02_phish_invoice_html_attachment"])
    assert {"ATT_DOUBLE_EXTENSION", "ATT_HTML_LOGIN_FORM", "ID_REPLYTO_MISMATCH", "RCV_LONG_DELAY"} <= ids
    # this sender passes SPF, DKIM and DMARC: the score must come from everything else
    assert "AUTH_DMARC_FAIL" not in ids


def test_bec_has_no_links_but_is_still_phishing(parsed, analyses):
    p, a = parsed["03_phish_bec_ceo_fraud"], analyses["03_phish_bec_ceo_fraud"]
    assert p.urls == [] and p.attachments == []
    assert {"ID_EXEC_IMPERSONATION", "ID_REPLYTO_MISMATCH", "LANG_SECRECY", "LANG_FINANCIAL"} <= rule_ids(a)


def test_lookalike_domain_passes_auth_and_still_caught(analyses):
    a = analyses["04_phish_lookalike_domain"]
    assert a.auth["dmarc_reported"] == "pass"
    assert {"ID_LOOKALIKE_SENDER", "URL_LOOKALIKE", "URL_DISPLAY_MISMATCH"} <= rule_ids(a)
    assert not any(f.category == "credit" for f in a.findings)       # no trust credit for an impersonator


def test_compromised_vendor_is_only_suspicious_and_gets_credit(analyses):
    a = analyses["05_phish_invoice_macro_vendor_compromise"]
    assert "ATT_RISKY_EXTENSION" in rule_ids(a) and "OK_DMARC_ALIGNED" in rule_ids(a)
    assert a.verdict == "suspicious"


def test_idn_sample(analyses):
    ids = rule_ids(analyses["06_phish_idn_homoglyph"])
    assert {"URL_PUNYCODE", "ID_LOOKALIKE_SENDER", "ID_DISPLAY_NAME_BRAND"} <= ids


def test_forged_authentication_header_and_url_tricks(analyses):
    a = analyses["07_phish_parcel_ip_shortener"]
    assert {"AUTH_EXTRA_HEADER", "URL_IP_LITERAL", "URL_USERINFO", "URL_SHORTENER", "RCV_TIME_ORDER"} <= rule_ids(a)
    assert a.auth["dmarc_reported"] == "fail"             # the fake 'dmarc=pass' header was ignored


def test_third_party_return_path_is_not_penalised_when_dkim_aligned(analyses):
    a = analyses["09_legit_newsletter_esp"]
    ids = rule_ids(a)
    assert "ID_RETURNPATH_THIRDPARTY" in ids and "ID_RETURNPATH_MISMATCH" not in ids
    assert next(f for f in a.findings if f.rule_id == "ID_RETURNPATH_THIRDPARTY").points == 0


def test_alignment_is_recomputed(parsed):
    p = parsed["09_legit_newsletter_esp"]
    au = summarise_auth(p)
    assert au["spf_reported"] == "pass" and not au["spf_aligned"]     # SPF passed for the mailing service
    assert au["dkim_aligned"] and au["dmarc_recomputed"] == "pass"


def test_dmarc_pass_with_no_alignment_is_flagged(parsed):
    p = parsed["09_legit_newsletter_esp"]
    # same message, but pretend the DKIM domain is somebody else's
    for h in p.auth_headers:
        for r in h.results:
            if r.method == "dkim":
                r.props["header.d"] = "someone-else.test"
    a = analyze(p)
    assert "AUTH_DMARC_INCONSISTENT" in rule_ids(a)


def test_score_is_clamped_and_every_finding_has_attack_or_none(analyses):
    for a in analyses.values():
        assert 0 <= a.score <= 100
        for f in a.findings:
            assert isinstance(f.attack, list)
            assert f.points != 0 or f.severity == "info"


def test_thresholds():
    assert verdict_for(0) == "likely legit"
    assert verdict_for(C.SUSPICIOUS_THRESHOLD - 1) == "likely legit"
    assert verdict_for(C.SUSPICIOUS_THRESHOLD) == "suspicious"
    assert verdict_for(C.PHISHING_THRESHOLD - 1) == "suspicious"
    assert verdict_for(C.PHISHING_THRESHOLD) == "phishing"


def test_language_scan():
    hits = scan_language("URGENT: verify your account immediately. Are you at your desk? Buy gift cards.")
    assert set(hits) == {"urgency", "credential", "secrecy", "financial"}
    assert scan_language("Lunch on Friday? The agenda is attached.") == {}


def test_attack_ids_used_are_in_the_mitre_table(analyses):
    from phishlab.mitre import TECHNIQUES
    used = {t for a in analyses.values() for f in a.findings for t in f.attack}
    assert used <= set(TECHNIQUES)
    assert {"T1566.001", "T1566.002"} <= used


def test_samples_are_labelled_and_use_reserved_names_only(samples_dir, parsed):
    import re
    allowed = re.compile(r"(\.test|\.invalid|(^|\.)example\.com)$")
    doc_ips = re.compile(r"^(192\.0\.2|198\.51\.100|203\.0\.113|10\.)\.?")
    for name, p in parsed.items():
        assert p.synthetic, name
        hosts = {p.from_domain, p.return_path_domain, p.message_id_domain, *p.reply_to_domains}
        hosts |= {u.host for u in p.urls}
        hosts |= {h.from_host for h in p.hops} | {h.by_host for h in p.hops}
        for host in hosts:
            if not host:
                continue
            assert allowed.search(host) or re.match(r"^\d+\.\d+\.\d+\.\d+$", host), (name, host)
        for h in p.hops:
            assert doc_ips.match(h.from_ip), (name, h.from_ip)
        assert b"SYNTHETIC SAMPLE" in p.raw_bytes


def test_manifest_covers_every_sample(samples_dir):
    import json
    m = json.loads((samples_dir / "manifest.json").read_text())
    for f in samples_dir.glob("*.eml"):
        assert f.name in m
    assert set(m.values().__iter__().__next__()) >= {"scenario", "ground_truth", "expected_verdict"}
    assert len(specs()) == 11
