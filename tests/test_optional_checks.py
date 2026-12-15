import json

import pytest

from phishlab import dkimcheck, dnscheck
from phishlab.analyze import analyze
from phishlab.parser import parse_eml


# ---------------------------------------------------------------- DNS (always mocked: tests never need a network)
class FakeAnswer:
    def __init__(self, text):
        self.strings = [text.encode()]


class FakeResolver:
    def __init__(self, records):
        self.records = records

    def resolve(self, name, rtype):
        import dns.resolver
        if name not in self.records:
            raise dns.resolver.NXDOMAIN()
        return [FakeAnswer(t) for t in self.records[name]]


def test_spf_analysis_flags_weak_endings():
    assert dnscheck.analyze_spf("v=spf1 include:_spf.x.test -all")["issues"] == []
    assert any("softfail" in i for i in dnscheck.analyze_spf("v=spf1 mx ~all")["issues"])
    assert any("ANY server" in i for i in dnscheck.analyze_spf("v=spf1 +all")["issues"])
    assert any("neutral" in i for i in dnscheck.analyze_spf("v=spf1 ?all")["issues"])


def test_dmarc_analysis():
    ok = dnscheck.analyze_dmarc("v=DMARC1; p=reject; rua=mailto:d@x.test")
    assert ok["policy"] == "reject" and ok["issues"] == []
    weak = dnscheck.analyze_dmarc("v=DMARC1; p=none")
    assert any("monitors" in i for i in weak["issues"]) and any("rua" in i for i in weak["issues"])


@pytest.mark.skipif(not dnscheck.available(), reason="dnspython not installed")
def test_lookup_domain_with_fake_resolver():
    r = FakeResolver({"good.test": ["v=spf1 -all"], "_dmarc.good.test": ["v=DMARC1; p=reject"]})
    res = dnscheck.lookup_domain("good.test", r)
    assert res["spf"]["all"] == "-all" and res["dmarc"]["policy"] == "reject"
    missing = dnscheck.lookup_domain("nothing.test", r)
    assert missing["spf"]["record"] is None and missing["dmarc"]["record"] is None


def test_lookup_skipped_when_offline(monkeypatch):
    monkeypatch.setattr(dnscheck, "is_online", lambda resolver=None: False)
    if not dnscheck.available():
        pytest.skip("dnspython not installed")
    out = dnscheck.lookup_many(["a.test", "b.test"])
    assert out["status"].startswith("skipped") and out["domains"] == {}


@pytest.mark.skipif(not dnscheck.available(), reason="dnspython not installed")
def test_lookup_skipped_when_resolver_cannot_answer_txt(monkeypatch):
    monkeypatch.setattr(dnscheck, "is_online", lambda resolver=None: True)
    monkeypatch.setattr(dnscheck, "make_resolver", lambda timeout=3.0: FakeResolver({}))
    out = dnscheck.lookup_many(["a.test"])
    assert out["status"].startswith("skipped") and "TXT" in out["status"] and out["domains"] == {}


@pytest.mark.skipif(not dnscheck.available(), reason="dnspython not installed")
def test_lookup_runs_when_canary_works(monkeypatch):
    fake = FakeResolver({"gmail.com": ["v=spf1 redirect=_spf.example.test"], "a.test": ["v=spf1 -all"],
                         "_dmarc.a.test": ["v=DMARC1; p=quarantine"]})
    monkeypatch.setattr(dnscheck, "is_online", lambda resolver=None: True)
    monkeypatch.setattr(dnscheck, "make_resolver", lambda timeout=3.0: fake)
    out = dnscheck.lookup_many(["a.test"])
    assert out["status"] == "ok" and out["domains"]["a.test"]["dmarc"]["policy"] == "quarantine"


def test_lookup_skipped_without_dnspython(monkeypatch):
    monkeypatch.setattr(dnscheck, "dns", None)
    out = dnscheck.lookup_many(["a.test"])
    assert out["status"].startswith("skipped") and out["domains"] == {}


# ---------------------------------------------------------------- DKIM
pytestmark_dkim = pytest.mark.skipif(not dkimcheck.available(), reason="dkimpy not installed")


@pytestmark_dkim
def test_dkim_demo_signed_passes_and_tampered_fails(dkim_dir):
    result = json.loads((dkim_dir / "dkim_demo_result.json").read_text())["results"]
    assert result["12_dkim_signed_ok"]["status"] == "pass"
    assert result["13_dkim_body_tampered"]["status"] == "fail"
    # and a fresh verification from the files on disk agrees
    good = (dkim_dir / "12_dkim_signed_ok.eml").read_bytes()
    bad = (dkim_dir / "13_dkim_body_tampered.eml").read_bytes()
    assert dkimcheck.verify_message(good, keydir=dkim_dir)["status"] == "pass"
    assert dkimcheck.verify_message(bad, keydir=dkim_dir)["status"] == "fail"


@pytestmark_dkim
def test_private_key_is_not_written_to_disk(dkim_dir):
    for f in dkim_dir.iterdir():
        assert b"PRIVATE KEY" not in f.read_bytes(), f.name


@pytestmark_dkim
def test_dkim_without_a_key_is_skipped_not_failed(dkim_dir, tmp_path):
    good = (dkim_dir / "12_dkim_signed_ok.eml").read_bytes()
    res = dkimcheck.verify_message(good, keydir=tmp_path)
    assert res["status"] == "skipped"


@pytestmark_dkim
def test_tampered_mail_is_suspicious_and_signed_mail_is_not(dkim_dir):
    ok = parse_eml(dkim_dir / "12_dkim_signed_ok.eml")
    bad = parse_eml(dkim_dir / "13_dkim_body_tampered.eml")
    a_ok = analyze(ok, dkim_local=dkimcheck.verify_message(ok.raw_bytes, keydir=dkim_dir))
    a_bad = analyze(bad, dkim_local=dkimcheck.verify_message(bad.raw_bytes, keydir=dkim_dir))
    assert a_ok.verdict == "likely legit"
    assert a_bad.verdict == "suspicious"
    assert {"AUTH_DKIM_FAIL", "AUTH_DKIM_LOCAL_FAIL"} <= {f.rule_id for f in a_bad.findings}


def test_verify_message_skips_when_dkimpy_missing(monkeypatch):
    monkeypatch.setattr(dkimcheck, "_dkim", None)
    assert dkimcheck.verify_message(b"From: a@b.test\r\n\r\nhi")["status"] == "skipped"
