from phishlab.parser import host_of, parse_auth_results, parse_received, userinfo_of
from phishlab.util import defang_url, registered_domain, same_org


def test_received_chain_is_oldest_first_with_delays(parsed):
    p = parsed["07_phish_parcel_ip_shortener"]
    assert [h.index for h in p.hops] == [1, 2, 3]
    assert p.hops[0].from_host == "bulk-3.mailer-77.invalid"
    assert p.hops[0].from_ip == "192.0.2.150"
    assert p.hops[-1].by_host == "mx.example.com" and p.hops[-1].trusted
    assert not p.hops[0].trusted
    assert p.hops[1].delay_s < 0            # the faked backwards timestamp


def test_parse_received_handles_garbage():
    hops = parse_received(["nonsense without structure"])
    assert len(hops) == 1 and hops[0].timestamp is None


def test_identity_headers(parsed):
    p = parsed["02_phish_invoice_html_attachment"]
    assert p.from_addr == "accounts@northgate-supplies.test"
    assert p.from_domain == "northgate-supplies.test"
    assert p.return_path_domain == "northgate-supplies.test"
    assert p.reply_to == ["payments.team@freemail.test"]
    assert p.synthetic


def test_authentication_results_parsing():
    h = parse_auth_results("mx.example.com; spf=pass (ok) smtp.mailfrom=a.test; "
                           "dkim=fail header.d=a.test header.s=s1; dmarc=fail (p=REJECT sp=NONE) header.from=a.test")
    assert h.authserv_id == "mx.example.com"
    by = {r.method: r for r in h.results}
    assert by["spf"].result == "pass" and by["spf"].props["smtp.mailfrom"] == "a.test"
    assert by["dkim"].result == "fail" and by["dkim"].props["header.s"] == "s1"
    assert by["dmarc"].result == "fail" and "p=REJECT" in by["dmarc"].comment


def test_multiple_authentication_headers_are_kept(parsed):
    p = parsed["07_phish_parcel_ip_shortener"]
    servers = [h.authserv_id for h in p.auth_headers]
    assert "mx.example.com" in servers and "mx.mailer-77.invalid" in servers


def test_href_behind_display_text_is_extracted(parsed):
    p = parsed["01_phish_credential_harvest"]
    anchors = [u for u in p.urls if u.source == "html-a"]
    assert any("account.microsoft.com" in u.display_text and u.host == "login.micros0ft-365.test" for u in anchors)


def test_userinfo_trick_is_seen():
    url = "http://express-track.test@203.0.113.45/help"
    assert host_of(url) == "203.0.113.45"
    assert userinfo_of(url) == "express-track.test"


def test_attachment_sha256_matches_real_bytes(parsed):
    import hashlib
    p = parsed["10_legit_receipt_pdf"]
    att = p.attachments[0]
    assert att.filename == "Receipt_2026-12.pdf" and att.magic == "pdf"
    assert len(att.sha256) == 64
    assert att.size > 100
    from phishlab.generate_samples import tiny_pdf
    assert att.sha256 == hashlib.sha256(tiny_pdf("SYNTHETIC SAMPLE RECEIPT")).hexdigest()


def test_macro_attachment_looks_like_zip(parsed):
    att = parsed["05_phish_invoice_macro_vendor_compromise"].attachments[0]
    assert att.filename.endswith(".docm") and att.magic == "zip/ooxml"


def test_domain_helpers():
    assert registered_domain("mail.shop.example.co.uk") == "example.co.uk"
    assert registered_domain("a.b.example.com") == "example.com"
    assert same_org("mail.example.com", "example.com")
    assert not same_org("example.com", "example.net")


def test_defang():
    assert defang_url("http://login.evil.test/a?x=1") == "hxxp://login[.]evil[.]test/a?x=1"
    assert defang_url("https://u@host.test/") == "hxxps://u[@]host[.]test/"
