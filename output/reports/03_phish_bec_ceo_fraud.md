# Triage report: 03_phish_bec_ceo_fraud

> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged.

## Verdict

| | |
|---|---|
| **Verdict** | **PHISHING** |
| **Risk score** | 70 / 100 (raw 70) |
| Thresholds | phishing at 60 or more, suspicious at 30 or more |

## Who is it from?

| Field | Value |
|---|---|
| Subject | Quick favour - are you available? |
| Date | Mon, 07 Dec 2026 10:15:30 +0000 |
| From (display name) | Dana Whitfield |
| From (address) | dana[.]whitfield[.]ceo[@]freemail[.]test |
| Return-Path | dana[.]whitfield[.]ceo[@]freemail[.]test |
| Reply-To | dwhitfield[.]office[@]mailbox-relay[.]test |
| To | jordan.lee@example.com |
| Message-ID | c4a9e0@freemail.test |

## Authentication (from my gateway: mx.example.com)

| Check | Reported result | Domain checked | Aligned with From? |
|---|---|---|---|
| SPF | pass | freemail.test | yes |
| DKIM | pass | freemail.test | yes |
| DMARC | pass (p=none) | freemail[.]test | I re-computed: pass |

Local DKIM re-check (dkimpy, key from the local folder): **skipped**. no public key available for fm2026._domainkey.freemail.test (sample is synthetic, so none is published)

## Received chain (oldest first)

Only the last hop was written by my own gateway. Earlier hops are claims by the sender and can be forged.

| # | From host | From IP | By | Time | Delay | Trust |
|---|---|---|---|---|---|---|
| 1 | webmail[.]freemail[.]test | 192[.]0[.]2[.]88 | mta[.]freemail[.]test | 2026-12-07T15:15:29+00:00 | - | claimed |
| 2 | mta[.]freemail[.]test | 192[.]0[.]2[.]15 | mx[.]example[.]com | 2026-12-07T10:15:32-05:00 | +3 s | my gateway |

## Links

No links found.

## Attachments

No attachments.

## Lookalike / homoglyph domains

None found.

## Language

- **urgency:** 'urgently'
- **financial:** 'wire transfer', 'gift cards', 'process a payment'
- **secrecy:** 'keep this confidential', 'are you available', 'are you at your desk', 'i'm in a meeting', 'can't take calls', 'quick favour'

## Findings and score

| Points | Severity | Rule | What I found | ATT&CK |
|---:|---|---|---|---|
| +22 | high | ID_EXEC_IMPERSONATION | Display name matches an executive (CEO). 'Dana Whitfield' is on freemail.test, not my organisation's domain. Classic CEO-fraud pattern. | T1656 |
| +14 | high | LANG_SECRECY | Secrecy / availability pressure (BEC pattern). Matched 6 phrase(s). | T1656 |
| +12 | medium | ID_REPLYTO_MISMATCH | Reply-To goes to a different domain. Replies would not go back to the sender's domain. This is typical in BEC and invoice fraud. | T1656 |
| +12 | medium | LANG_FINANCIAL | Money or payment wording. Matched 3 phrase(s). | T1656 |
| +6 | low | ID_FREEMAIL_SENDER | Sender uses a free mail account. Business or executive mail normally comes from the company's own domain. | T1585.002 |
| +4 | medium | LANG_URGENCY | Pressure / urgency wording. Matched 1 phrase(s). | - |

Total: **70** raw points, clamped to 0-100 = **70**.

## MITRE ATT&CK mapping

- T1585.002 Establish Accounts: Email Accounts (Resource Development)
- T1656 Impersonation (Defense Evasion)

## Live DNS lookup (SPF / DMARC)

Skipped: skipped: this network answers A lookups but not TXT lookups (canary gmail.com had no SPF record), so results would be wrong

## Recommended actions

1. **Contain:** pull the message from all mailboxes (search by sender, subject and message-id) and quarantine it.
2. **BEC check:** confirm any payment or gift-card request by phone using a number from the company directory, not from the email. Alert Finance.
3. **Note:** SPF/DKIM/DMARC passed. Passing authentication only proves the sending domain; it does not prove the sender is honest. Consider a compromised or look-alike account.
4. **Find out who was reached:** list every recipient, and check proxy and DNS logs for anyone who visited the links. If someone clicked or typed a password, reset it and revoke sessions.
5. **Tell the user:** send the reporter a short thank-you and what to do next (see docs/PLAYBOOK.md).
