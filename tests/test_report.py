import csv
import json
import re
from pathlib import Path

from phishlab.__main__ import main
from phishlab.report import collect_iocs


def run_cli(samples_dir, out, *extra):
    return main(["analyze", str(samples_dir), "--out", str(out), *extra])


def test_cli_writes_all_outputs(samples_dir, tmp_path):
    out = tmp_path / "out"
    assert run_cli(samples_dir, out) == 0
    for name in ("summary.md", "iocs.csv", "iocs.json", "results.json", "risk_summary.png", "findings_heatmap.png"):
        assert (out / name).stat().st_size > 0, name
    reports = sorted((out / "reports").glob("*.md"))
    assert len(reports) == 11
    png = (out / "risk_summary.png").read_bytes()
    assert png.startswith(b"\x89PNG")


def test_reports_never_contain_a_live_looking_url(samples_dir, tmp_path):
    out = tmp_path / "out"
    run_cli(samples_dir, out)
    for f in list((out / "reports").glob("*.md")) + [out / "summary.md", out / "iocs.csv", out / "iocs.json"]:
        text = f.read_text()
        assert not re.search(r"https?://", text), f.name


def test_report_sections(samples_dir, tmp_path):
    out = tmp_path / "out"
    run_cli(samples_dir, out)
    text = (out / "reports" / "01_phish_credential_harvest.md").read_text()
    for heading in ("## Verdict", "## Authentication", "## Received chain", "## Links", "## Attachments",
                    "## Lookalike", "## Language", "## Findings and score", "## MITRE ATT&CK mapping",
                    "## Recommended actions"):
        assert heading in text, heading
    assert "PHISHING" in text and "T1566.002" in text
    assert "hxxps://account[.]microsoft[.]com/password/keep" in text          # the text the victim sees
    assert "hxxp://login[.]micros0ft-365[.]test" in text           # where it really goes, defanged


def test_iocs_only_from_non_legit_mail_and_defanged(samples_dir, tmp_path):
    out = tmp_path / "out"
    run_cli(samples_dir, out)
    rows = list(csv.DictReader(open(out / "iocs.csv")))
    assert rows and {r["verdict"] for r in rows} <= {"phishing", "suspicious"}
    assert not any(r["source_email"].startswith(("08_", "09_", "10_")) for r in rows)
    types = {r["type"] for r in rows}
    assert {"domain", "url", "ip", "sha256", "email", "filename"} <= types
    for r in rows:
        if r["type"] in ("domain", "url", "ip"):
            assert "[.]" in r["indicator"], r
        if r["type"] == "sha256":
            assert re.fullmatch(r"[0-9a-f]{64}", r["indicator"])
    domains = {r["indicator"] for r in rows if r["type"] == "domain"}
    assert "freemail[.]test" not in domains and "shrt[.]test" not in domains       # shared services: block the address or URL instead
    data = json.loads((out / "iocs.json").read_text())
    assert data["count"] == len(rows)
    assert not any("example[.]com" in r["indicator"] for r in rows if r["type"] in ("domain", "email"))   # never block my own domain


def test_raw_iocs_flag(samples_dir, tmp_path):
    out = tmp_path / "out"
    run_cli(samples_dir, out, "--raw-iocs")
    text = (out / "iocs.csv").read_text()
    assert "micros0ft-365.test" in text and "hxxp" not in text


def test_dns_flag_is_skipped_gracefully_offline(samples_dir, tmp_path, monkeypatch):
    from phishlab import dnscheck
    monkeypatch.setattr(dnscheck, "is_online", lambda resolver=None: False)
    out = tmp_path / "out"
    assert run_cli(samples_dir, out, "--dns") == 0
    assert json.loads((out / "dns_lookup.json").read_text())["status"].startswith("skipped") or not dnscheck.available()
    assert "Skipped" in (out / "reports" / "01_phish_credential_harvest.md").read_text()


def test_committed_outputs_match_expectations():
    root = Path(__file__).resolve().parents[1]
    results = json.loads((root / "output" / "results.json").read_text())
    manifest = json.loads((root / "samples" / "manifest.json").read_text())
    assert len(results) == len(manifest) == 13
    for r in results:
        assert r["verdict"] == manifest[r["email"] + ".eml"]["expected_verdict"], r["email"]
    for name in ("risk_summary.png", "findings_heatmap.png", "iocs.csv", "iocs.json", "summary.md"):
        assert (root / "output" / name).exists()
