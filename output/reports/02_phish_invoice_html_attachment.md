# Triage report: 02_phish_invoice_html_attachment

> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged.

## Verdict

| | |
|---|---|
| **Verdict** | **PHISHING** |
| **Risk score** | 84 / 100 (raw 84) |
| Thresholds | phishing at 60 or more, suspicious at 30 or more |

## Who is it from?

| Field | Value |
|---|---|
| Subject | Outstanding invoice INV-20481 - payment overdue |
| Date | Fri, 04 Dec 2026 08:41:05 +0000 |
| From (display name) | Accounts Receivable |
| From (address) | accounts[@]northgate-supplies[.]test |
| Return-Path | accounts[@]northgate-supplies[.]test |
| Reply-To | payments[.]team[@]freemail[.]test |
| To | jordan.lee@example.com |
| Message-ID | b77d01@northgate-supplies.test |

## Authentication (from my gateway: mx.example.com)

| Check | Reported result | Domain checked | Aligned with From? |
|---|---|---|---|
| SPF | pass | northgate-supplies.test | yes |
| DKIM | pass | northgate-supplies.test | yes |
| DMARC | pass (p=none) | northgate-supplies[.]test | I re-computed: pass |

Local DKIM re-check (dkimpy, key from the local folder): **skipped**. no public key available for mail1._domainkey.northgate-supplies.test (sample is synthetic, so none is published)

## Received chain (oldest first)

Only the last hop was written by my own gateway. Earlier hops are claims by the sender and can be forged.

| # | From host | From IP | By | Time | Delay | Trust |
|---|---|---|---|---|---|---|
| 1 | mail[.]northgate-supplies[.]test | 203[.]0[.]113[.]77 | smtp1[.]northgate-supplies[.]test | 2026-12-03T23:30:00+00:00 | - | claimed |
| 2 | smtp1[.]northgate-supplies[.]test | 203[.]0[.]113[.]77 | mx[.]example[.]com | 2026-12-04T03:41:09-05:00 | +9.2 h | my gateway |

## Links

No links found.

## Attachments

| File | Type (header) | Real type (bytes) | Size | SHA-256 |
|---|---|---|---|---|
| Invoice_INV-20481.pdf.html | text/html | html | 416 B | cf5995a48483da1c9366018060a103be151a4f0e7b1d3389797785a46fb380eb |

_These hashes are for harmless placeholder files made for this lab._

## Lookalike / homoglyph domains

None found.

## Language

- **urgency:** 'final notice'
- **credential:** 'sign in to view'
- **financial:** 'payment overdue', 'outstanding invoice', 'remittance', 'invoice'
- **lure:** 'open the attached'

## Findings and score

| Points | Severity | Rule | What I found | ATT&CK |
|---:|---|---|---|---|
| +25 | high | ATT_HTML_LOGIN_FORM | HTML attachment contains a login form. An offline fake login page: the attachment is the phishing site. | T1566.001, T1027.006, T1598.003 |
| +20 | high | ATT_DOUBLE_EXTENSION | Double file extension. 'Invoice_INV-20481.pdf.html' looks like a pdf file but really ends in .html. | T1566.001, T1204.002, T1036.007 |
| +12 | medium | ID_REPLYTO_MISMATCH | Reply-To goes to a different domain. Replies would not go back to the sender's domain. This is typical in BEC and invoice fraud. | T1656 |
| +12 | medium | ATT_RISKY_EXTENSION | Risky attachment type: .html. HTML file (HTML smuggling / fake login page) | T1566.001, T1204.002, T1027.006 |
| +12 | medium | LANG_FINANCIAL | Money or payment wording. Matched 4 phrase(s). | T1656 |
| +6 | high | LANG_CREDENTIAL | Asks for credentials or account details. Matched 1 phrase(s). | T1598.003 |
| +5 | medium | LANG_LURE | Lure wording (enable content, claim reward ...). Matched 1 phrase(s). | T1204.001 |
| +4 | medium | LANG_URGENCY | Pressure / urgency wording. Matched 1 phrase(s). | - |
| +3 | low | RCV_LONG_DELAY | A hop took more than 6 hours. Hop 2 waited 9.2 hours. Can mean a queued bulk run or a replayed message. | - |
| -5 | good | OK_DKIM_ALIGNED | Aligned DKIM signature. Signed by northgate-supplies.test. | - |
| -10 | good | OK_DMARC_ALIGNED | DMARC pass with aligned SPF or DKIM. The From domain's owner vouches for this message. | - |

Total: **84** raw points, clamped to 0-100 = **84**.

## MITRE ATT&CK mapping

- T1027.006 Obfuscated Files or Information: HTML Smuggling (Defense Evasion)
- T1036.007 Masquerading: Double File Extension (Defense Evasion)
- T1204.001 User Execution: Malicious Link (Execution)
- T1204.002 User Execution: Malicious File (Execution)
- T1566.001 Phishing: Spearphishing Attachment (Initial Access)
- T1598.003 Phishing for Information: Spearphishing Link (Reconnaissance)
- T1656 Impersonation (Defense Evasion)

## Live DNS lookup (SPF / DMARC)

Skipped: skipped: this network answers A lookups but not TXT lookups (canary gmail.com had no SPF record), so results would be wrong

## Recommended actions

1. **Contain:** pull the message from all mailboxes (search by sender, subject and message-id) and quarantine it.
2. **Attachment:** search the SHA-256 on VirusTotal first (do not upload private files) and detonate in a sandbox before anyone opens it. Check endpoint logs for the file name and hash.
3. **BEC check:** confirm any payment or gift-card request by phone using a number from the company directory, not from the email. Alert Finance.
4. **Note:** SPF/DKIM/DMARC passed. Passing authentication only proves the sending domain; it does not prove the sender is honest. Consider a compromised or look-alike account.
5. **Find out who was reached:** list every recipient, and check proxy and DNS logs for anyone who visited the links. If someone clicked or typed a password, reset it and revoke sessions.
6. **Tell the user:** send the reporter a short thank-you and what to do next (see docs/PLAYBOOK.md).
