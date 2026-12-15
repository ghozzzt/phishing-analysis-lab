# Triage report: 05_phish_invoice_macro_vendor_compromise

> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged.

## Verdict

| | |
|---|---|
| **Verdict** | **SUSPICIOUS** |
| **Risk score** | 33 / 100 (raw 33) |
| Thresholds | phishing at 60 or more, suspicious at 30 or more |

## Who is it from?

| Field | Value |
|---|---|
| Subject | Remittance advice for December |
| Date | Wed, 09 Dec 2026 11:20:00 +0000 |
| From (display name) | Maya Okafor |
| From (address) | billing[@]bluepeak-logistics[.]test |
| Return-Path | billing[@]bluepeak-logistics[.]test |
| Reply-To | (none) |
| To | jordan.lee@example.com |
| Message-ID | 3d0f77@bluepeak-logistics.test |

## Authentication (from my gateway: mx.example.com)

| Check | Reported result | Domain checked | Aligned with From? |
|---|---|---|---|
| SPF | pass | bluepeak-logistics.test | yes |
| DKIM | pass | bluepeak-logistics.test | yes |
| DMARC | pass (p=reject) | bluepeak-logistics[.]test | I re-computed: pass |

Local DKIM re-check (dkimpy, key from the local folder): **skipped**. no public key available for bp2026._domainkey.bluepeak-logistics.test (sample is synthetic, so none is published)

## Received chain (oldest first)

Only the last hop was written by my own gateway. Earlier hops are claims by the sender and can be forged.

| # | From host | From IP | By | Time | Delay | Trust |
|---|---|---|---|---|---|---|
| 1 | mail[.]bluepeak-logistics[.]test | 192[.]0[.]2[.]201 | smtp[.]bluepeak-logistics[.]test | 2026-12-09T16:20:00+00:00 | - | claimed |
| 2 | smtp[.]bluepeak-logistics[.]test | 192[.]0[.]2[.]201 | mx[.]example[.]com | 2026-12-09T11:20:03-05:00 | +3 s | my gateway |

## Links

No links found.

## Attachments

| File | Type (header) | Real type (bytes) | Size | SHA-256 |
|---|---|---|---|---|
| Remittance_Advice_Dec.docm | application/vnd.ms-word.document.macroenabled.12 | zip/ooxml | 360 B | 00be8d73e6d0ab8cd714a09db763abb4bd84cba9782b9c7f8f3f6f05b9f03abf |

_These hashes are for harmless placeholder files made for this lab._

## Lookalike / homoglyph domains

None found.

## Language

- **financial:** 'remittance', 'purchase order'
- **lure:** 'enable content', 'open the attached'

## Findings and score

| Points | Severity | Rule | What I found | ATT&CK |
|---:|---|---|---|---|
| +30 | high | ATT_RISKY_EXTENSION | Risky attachment type: .docm. macro-enabled document | T1566.001, T1204.002 |
| +10 | medium | LANG_LURE | Lure wording (enable content, claim reward ...). Matched 2 phrase(s). | T1204.001 |
| +8 | medium | LANG_FINANCIAL | Money or payment wording. Matched 2 phrase(s). | T1656 |
| -5 | good | OK_DKIM_ALIGNED | Aligned DKIM signature. Signed by bluepeak-logistics.test. | - |
| -10 | good | OK_DMARC_ALIGNED | DMARC pass with aligned SPF or DKIM. The From domain's owner vouches for this message. | - |

Total: **33** raw points, clamped to 0-100 = **33**.

## MITRE ATT&CK mapping

- T1204.001 User Execution: Malicious Link (Execution)
- T1204.002 User Execution: Malicious File (Execution)
- T1566.001 Phishing: Spearphishing Attachment (Initial Access)
- T1656 Impersonation (Defense Evasion)

## Live DNS lookup (SPF / DMARC)

Skipped: skipped: this network answers A lookups but not TXT lookups (canary gmail.com had no SPF record), so results would be wrong

## Recommended actions

1. **Escalate to a Tier 2 analyst** for a second opinion before closing. Suspicious means the evidence is mixed.
2. **Contain:** pull the message from all mailboxes (search by sender, subject and message-id) and quarantine it.
3. **Attachment:** search the SHA-256 on VirusTotal first (do not upload private files) and detonate in a sandbox before anyone opens it. Check endpoint logs for the file name and hash.
4. **Note:** SPF/DKIM/DMARC passed. Passing authentication only proves the sending domain; it does not prove the sender is honest. Consider a compromised or look-alike account.
5. **Find out who was reached:** list every recipient, and check proxy and DNS logs for anyone who visited the links. If someone clicked or typed a password, reset it and revoke sessions.
6. **Tell the user:** send the reporter a short thank-you and what to do next (see docs/PLAYBOOK.md).
