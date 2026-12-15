"""Command line for the lab.

  python -m phishlab generate-samples          build the synthetic .eml files in samples/
  python -m phishlab dkim-demo                 make the self-signed DKIM demo emails
  python -m phishlab analyze samples           triage every .eml and write output/
  python -m phishlab analyze one.eml --dns     one file, with live SPF/DMARC lookups
"""
import argparse
import json
import sys
from pathlib import Path

from . import dkimcheck, dnscheck, generate_samples
from .analyze import analyze
from .parser import parse_eml
from .report import write_charts, write_email_report, write_iocs, write_summary


def find_emls(target: Path):
    return [target] if target.is_file() else sorted(target.rglob("*.eml"))


def run_analyze(args) -> int:
    target = Path(args.path)
    emls = find_emls(target)
    if not emls:
        print("no .eml files found in %s" % target, file=sys.stderr)
        return 1
    out = Path(args.out)
    (out / "reports").mkdir(parents=True, exist_ok=True)
    manifest = {}
    mf = (target if target.is_dir() else target.parent) / "manifest.json"
    if mf.exists():
        manifest = json.loads(mf.read_text())

    parsed = [parse_eml(f) for f in emls]
    dns_info, dns_status = None, None
    if args.dns:
        domains = set()
        for p in parsed:
            domains.update({p.from_domain, p.return_path_domain})
        dns_info = dnscheck.lookup_many(domains)
        dns_status = dns_info["status"]
        print("DNS lookups: %s" % dns_status)
        (out / "dns_lookup.json").write_text(json.dumps(dns_info, indent=2) + "\n")

    results = []
    for p in parsed:
        dkim_local = None
        if args.dkim_keys and p.dkim_signatures:
            dkim_local = dkimcheck.verify_message(p.raw_bytes, keydir=args.dkim_keys)
        a = analyze(p, dkim_local=dkim_local)
        results.append((p, a, dkim_local))
        write_email_report(p, a, out / "reports", dns_info=dns_info, dkim_local=dkim_local)

    rows = write_iocs(results, out, raw=args.raw_iocs)
    (out / "results.json").write_text(json.dumps([
        {"email": p.email_id, "score": a.score, "verdict": a.verdict, "raw_points": a.raw_points,
         "findings": [{"rule": f.rule_id, "points": f.points, "severity": f.severity, "title": f.title, "attack": f.attack} for f in a.findings]}
        for p, a, _ in results], indent=2) + "\n")
    write_summary(results, out, manifest, dns_status)
    write_charts(results, out)
    print("%-45s %5s  %s" % ("email", "score", "verdict"))
    for p, a, _ in results:
        print("%-45s %5d  %s" % (p.email_id, a.score, a.verdict))
    print("\n%d IOCs written to %s" % (len(rows), out / "iocs.csv"))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="phishlab", description="Phishing email triage lab (synthetic samples only)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate-samples")
    g.add_argument("--out", default="samples")
    d = sub.add_parser("dkim-demo")
    d.add_argument("--out", default="samples/dkim")
    a = sub.add_parser("analyze")
    a.add_argument("path")
    a.add_argument("--out", default="output")
    a.add_argument("--dns", action="store_true", help="live SPF/DMARC lookups with dnspython (skipped if offline)")
    a.add_argument("--dkim-keys", default=None, help="folder with selector._domainkey.domain.txt key files")
    a.add_argument("--raw-iocs", action="store_true", help="write IOCs un-defanged (only for pasting into a blocklist)")
    args = ap.parse_args(argv)
    if args.cmd == "generate-samples":
        m = generate_samples.write_samples(args.out)
        print("wrote %d samples to %s" % (len(m), args.out))
        return 0
    if args.cmd == "dkim-demo":
        res = dkimcheck.make_demo(args.out)
        print(json.dumps(res, indent=2))
        return 0
    return run_analyze(args)


if __name__ == "__main__":
    sys.exit(main())
