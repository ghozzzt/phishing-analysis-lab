# Triage report: 10_legit_receipt_pdf

> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged.

## Verdict

| | |
|---|---|
| **Verdict** | **LIKELY LEGIT** |
| **Risk score** | 0 / 100 (raw -15) |
| Thresholds | phishing at 60 or more, suspicious at 30 or more |

## Who is it from?

| Field | Value |
|---|---|
| Subject | Your CloudNotes receipt for December |
| Date | Tue, 01 Dec 2026 07:30:00 +0000 |
| From (display name) | CloudNotes Billing |
| From (address) | receipts[@]cloudnotes[.]test |
| Return-Path | receipts[@]cloudnotes[.]test |
| Reply-To | (none) |
| To | jordan.lee@example.com |
| Message-ID | r-20261201-77@cloudnotes.test |

## Authentication (from my gateway: mx.example.com)

| Check | Reported result | Domain checked | Aligned with From? |
|---|---|---|---|
| SPF | pass | cloudnotes.test | yes |
| DKIM | pass | cloudnotes.test | yes |
| DMARC | pass (p=reject) | cloudnotes[.]test | I re-computed: pass |

Local DKIM re-check (dkimpy, key from the local folder): **skipped**. no public key available for bill2026._domainkey.cloudnotes.test (sample is synthetic, so none is published)

## Received chain (oldest first)

Only the last hop was written by my own gateway. Earlier hops are claims by the sender and can be forged.

| # | From host | From IP | By | Time | Delay | Trust |
|---|---|---|---|---|---|---|
| 1 | out3[.]cloudnotes[.]test | 192[.]0[.]2[.]60 | mx[.]example[.]com | 2026-12-01T02:30:02-05:00 | - | my gateway |

## Links

| Where | Text shown | Real destination (defanged) |
|---|---|---|
| text | - | hxxps://cloudnotes[.]test/account/receipts/77 |

## Attachments

| File | Type (header) | Real type (bytes) | Size | SHA-256 |
|---|---|---|---|---|
| Receipt_2026-12.pdf | application/pdf | pdf | 599 B | 683c61e5cdf9bbd5f04eef241ae651f843201f530d61f5a16d45eb9b021ac4ad |

_These hashes are for harmless placeholder files made for this lab._

## Lookalike / homoglyph domains

None found.

## Language

No pressure, credential or payment wording found.

## Findings and score

| Points | Severity | Rule | What I found | ATT&CK |
|---:|---|---|---|---|
| -5 | good | OK_DKIM_ALIGNED | Aligned DKIM signature. Signed by cloudnotes.test. | - |
| -10 | good | OK_DMARC_ALIGNED | DMARC pass with aligned SPF or DKIM. The From domain's owner vouches for this message. | - |

Total: **-15** raw points, clamped to 0-100 = **0**.

## MITRE ATT&CK mapping

No techniques mapped (nothing suspicious).

## Live DNS lookup (SPF / DMARC)

Skipped: skipped: this network answers A lookups but not TXT lookups (canary gmail.com had no SPF record), so results would be wrong

## Recommended actions

1. Close as benign. No blocking needed.
2. If a user reported it, thank them and tell them why it is fine (aligned authentication, expected content).
