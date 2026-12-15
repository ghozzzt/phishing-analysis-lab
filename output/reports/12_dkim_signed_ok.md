# Triage report: 12_dkim_signed_ok

> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged.

## Verdict

| | |
|---|---|
| **Verdict** | **LIKELY LEGIT** |
| **Risk score** | 0 / 100 (raw -20) |
| Thresholds | phishing at 60 or more, suspicious at 30 or more |

## Who is it from?

| Field | Value |
|---|---|
| Subject | Q4 vendor payment confirmation |
| Date | Fri, 11 Dec 2026 09:30:00 +0000 |
| From (display name) | Priya Raman |
| From (address) | priya[.]raman[@]example[.]com |
| Return-Path | priya[.]raman[@]example[.]com |
| Reply-To | (none) |
| To | jordan.lee@example.com |
| Message-ID | dkimdemo-1@mail.example.com |

## Authentication (from my gateway: mx.example.com)

| Check | Reported result | Domain checked | Aligned with From? |
|---|---|---|---|
| SPF | pass | example.com | yes |
| DKIM | pass | example.com | yes |
| DMARC | pass (p=reject) | example[.]com | I re-computed: pass |

Local DKIM re-check (dkimpy, key from the local folder): **pass**. signature verified

## Received chain (oldest first)

Only the last hop was written by my own gateway. Earlier hops are claims by the sender and can be forged.

| # | From host | From IP | By | Time | Delay | Trust |
|---|---|---|---|---|---|---|
| 1 | laptop-priya[.]example[.]com | 10[.]20[.]4[.]30 | mx[.]example[.]com | 2026-12-11T09:30:04+00:00 | - | my gateway |

## Links

No links found.

## Attachments

No attachments.

## Lookalike / homoglyph domains

None found.

## Language

No pressure, credential or payment wording found.

## Findings and score

| Points | Severity | Rule | What I found | ATT&CK |
|---:|---|---|---|---|
| -5 | good | OK_DKIM_ALIGNED | Aligned DKIM signature. Signed by example.com. | - |
| -5 | good | OK_INTERNAL_SENDER | Authenticated sender on my own domain | - |
| -10 | good | OK_DMARC_ALIGNED | DMARC pass with aligned SPF or DKIM. The From domain's owner vouches for this message. | - |

Total: **-20** raw points, clamped to 0-100 = **0**.

## MITRE ATT&CK mapping

No techniques mapped (nothing suspicious).

## Live DNS lookup (SPF / DMARC)

Skipped: skipped: this network answers A lookups but not TXT lookups (canary gmail.com had no SPF record), so results would be wrong

## Recommended actions

1. Close as benign. No blocking needed.
2. If a user reported it, thank them and tell them why it is fine (aligned authentication, expected content).
