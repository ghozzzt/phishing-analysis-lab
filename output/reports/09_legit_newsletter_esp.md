# Triage report: 09_legit_newsletter_esp

> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged.

## Verdict

| | |
|---|---|
| **Verdict** | **LIKELY LEGIT** |
| **Risk score** | 0 / 100 (raw -17) |
| Thresholds | phishing at 60 or more, suspicious at 30 or more |

## Who is it from?

| Field | Value |
|---|---|
| Subject | Winter sale starts Friday: 20% off for subscribers |
| Date | Thu, 10 Dec 2026 13:00:00 +0000 |
| From (display name) | ShopBright |
| From (address) | news[@]shopbright[.]test |
| Return-Path | bounce-4411[@]mailer[.]esp-mail[.]test |
| Reply-To | (none) |
| To | jordan.lee@example.com |
| Message-ID | 4411.2026@mailer.esp-mail.test |

## Authentication (from my gateway: mx.example.com)

| Check | Reported result | Domain checked | Aligned with From? |
|---|---|---|---|
| SPF | pass | mailer.esp-mail.test | no |
| DKIM | pass | shopbright.test | yes |
| DMARC | pass (p=quarantine) | shopbright[.]test | I re-computed: pass |

Local DKIM re-check (dkimpy, key from the local folder): **skipped**. no public key available for s2026._domainkey.shopbright.test (sample is synthetic, so none is published)

## Received chain (oldest first)

Only the last hop was written by my own gateway. Earlier hops are claims by the sender and can be forged.

| # | From host | From IP | By | Time | Delay | Trust |
|---|---|---|---|---|---|---|
| 1 | mta12[.]esp-mail[.]test | 203[.]0[.]113[.]9 | mx-in[.]esp-mail[.]test | 2026-12-10T18:00:00+00:00 | - | claimed |
| 2 | mx-in[.]esp-mail[.]test | 203[.]0[.]113[.]10 | mx[.]example[.]com | 2026-12-10T13:00:04-05:00 | +4 s | my gateway |

## Links

| Where | Text shown | Real destination (defanged) |
|---|---|---|
| text | - | hxxps://shopbright[.]test/winter |
| text | - | hxxps://mailer[.]esp-mail[.]test/u/4411 |
| html-a | Browse the sale | hxxps://click[.]esp-mail[.]test/r/4411?to=winter |
| html-a | Unsubscribe | hxxps://mailer[.]esp-mail[.]test/u/4411 |

## Attachments

No attachments.

## Lookalike / homoglyph domains

None found.

## Language

No pressure, credential or payment wording found.

## Findings and score

| Points | Severity | Rule | What I found | ATT&CK |
|---:|---|---|---|---|
| +0 | info | ID_RETURNPATH_THIRDPARTY | Return-Path differs from From, but DKIM is aligned. Normal for a mailing service sending on behalf of shopbright.test. | - |
| -2 | good | OK_LIST_UNSUBSCRIBE | Has a List-Unsubscribe header. Bulk senders that follow the rules add one. Attackers rarely bother. | - |
| -5 | good | OK_DKIM_ALIGNED | Aligned DKIM signature. Signed by shopbright.test. | - |
| -10 | good | OK_DMARC_ALIGNED | DMARC pass with aligned SPF or DKIM. The From domain's owner vouches for this message. | - |

Total: **-17** raw points, clamped to 0-100 = **0**.

## MITRE ATT&CK mapping

No techniques mapped (nothing suspicious).

## Live DNS lookup (SPF / DMARC)

Skipped: skipped: this network answers A lookups but not TXT lookups (canary gmail.com had no SPF record), so results would be wrong

## Recommended actions

1. Close as benign. No blocking needed.
2. If a user reported it, thank them and tell them why it is fine (aligned authentication, expected content).
