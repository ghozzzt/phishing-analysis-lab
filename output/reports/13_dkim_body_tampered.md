# Triage report: 13_dkim_body_tampered

> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged.

## Verdict

| | |
|---|---|
| **Verdict** | **SUSPICIOUS** |
| **Risk score** | 38 / 100 (raw 38) |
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
| DKIM | fail | example.com | no |
| DMARC | pass (p=reject) | example[.]com | I re-computed: pass |

Local DKIM re-check (dkimpy, key from the local folder): **fail**. signature did not verify with the public key (body or signed headers were changed)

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

- **financial:** 'bank details have changed', 'new account'

## Findings and score

| Points | Severity | Rule | What I found | ATT&CK |
|---:|---|---|---|---|
| +20 | high | AUTH_DKIM_FAIL | DKIM result: fail. There is no valid signature that proves the message was not changed and came from the signing domain. | T1672 |
| +15 | high | AUTH_DKIM_LOCAL_FAIL | My own DKIM re-check also fails. dkimpy could not verify the signature with the published key. The message may have been changed after it was signed. | T1672 |
| +8 | medium | LANG_FINANCIAL | Money or payment wording. Matched 2 phrase(s). | T1656 |
| -5 | good | OK_INTERNAL_SENDER | Authenticated sender on my own domain | - |

Total: **38** raw points, clamped to 0-100 = **38**.

## MITRE ATT&CK mapping

- T1656 Impersonation (Defense Evasion)
- T1672 Email Spoofing (Defense Evasion)

## Live DNS lookup (SPF / DMARC)

Skipped: skipped: this network answers A lookups but not TXT lookups (canary gmail.com had no SPF record), so results would be wrong

## Recommended actions

1. **Escalate to a Tier 2 analyst** for a second opinion before closing. Suspicious means the evidence is mixed.
2. **Contain:** pull the message from all mailboxes (search by sender, subject and message-id) and quarantine it.
3. **Note:** SPF/DKIM/DMARC passed. Passing authentication only proves the sending domain; it does not prove the sender is honest. Consider a compromised or look-alike account.
4. **Find out who was reached:** list every recipient, and check proxy and DNS logs for anyone who visited the links. If someone clicked or typed a password, reset it and revoke sessions.
5. **Tell the user:** send the reporter a short thank-you and what to do next (see docs/PLAYBOOK.md).
