# Triage report: 06_phish_idn_homoglyph

> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged.

## Verdict

| | |
|---|---|
| **Verdict** | **PHISHING** |
| **Risk score** | 100 / 100 (raw 157) |
| Thresholds | phishing at 60 or more, suspicious at 30 or more |

## Who is it from?

| Field | Value |
|---|---|
| Subject | Your Apple ID has been locked - verify your account |
| Date | Thu, 10 Dec 2026 06:12:00 +0000 |
| From (display name) | Apple ID Support |
| From (address) | noreply[@]xn--pple-support-w9j[.]test |
| Return-Path | noreply[@]xn--pple-support-w9j[.]test |
| Reply-To | (none) |
| To | jordan.lee@example.com |
| Message-ID | a1b2c3@xn--pple-support-w9j.test |

## Authentication (from my gateway: mx.example.com)

| Check | Reported result | Domain checked | Aligned with From? |
|---|---|---|---|
| SPF | fail | xn--pple-support-w9j.test | no |
| DKIM | none | - | no |
| DMARC | fail (p=none) | xn--pple-support-w9j[.]test | I re-computed: fail |

## Received chain (oldest first)

Only the last hop was written by my own gateway. Earlier hops are claims by the sender and can be forged.

| # | From host | From IP | By | Time | Delay | Trust |
|---|---|---|---|---|---|---|
| 1 | mail[.]xn--pple-support-w9j[.]test | 198[.]51[.]100[.]66 | mx[.]example[.]com | 2026-12-10T06:12:02-05:00 | - | my gateway |

## Links

| Where | Text shown | Real destination (defanged) |
|---|---|---|
| text | - | hxxp://xn--pple-support-w9j[.]test/appleid/unlock |
| html-a | Unlock my Apple ID | hxxp://xn--pple-support-w9j[.]test/appleid/unlock |

## Attachments

No attachments.

## Lookalike / homoglyph domains

| Where | Domain (defanged) | Imitates | Technique |
|---|---|---|---|
| From | xn--pple-support-w9j[.]test | apple.com | IDN homoglyph (inside a longer name) |
| URL | xn--pple-support-w9j[.]test | apple.com | IDN homoglyph (inside a longer name) |

## Language

- **urgency:** 'immediately', 'account will be disabled'
- **credential:** 'verify your account', 'verify your identity', 'unusual sign-in'

## Findings and score

| Points | Severity | Rule | What I found | ATT&CK |
|---:|---|---|---|---|
| +30 | high | ID_LOOKALIKE_SENDER | From domain imitates apple.com. IDN homoglyph (inside a longer name): 'аpple' inside 'аpple-support' imitates 'apple' | T1583.001, T1656 |
| +28 | high | URL_LOOKALIKE | Link goes to a lookalike domain. hxxp://xn--pple-support-w9j[.]test/appleid/unlock imitates apple.com (IDN homoglyph (inside a longer name)); hxxp://xn--pple-support-w9j[.]test/appleid/unlock imitates apple.com (IDN homoglyph (inside a longer name)) | T1566.002, T1204.001, T1583.001 |
| +25 | high | AUTH_DMARC_FAIL | DMARC result: fail. Neither SPF nor DKIM passed in alignment with the From domain (policy: none). | T1672 |
| +20 | high | ID_DISPLAY_NAME_BRAND | Display name claims a brand the domain doesn't own. The name says 'Apple ID Support' but the address is on xn--pple-support-w9j.test, not apple.com. | T1656 |
| +15 | high | AUTH_SPF_FAIL | SPF result: fail. The sending server is not authorised by the domain's SPF record (or there is no record). | T1672 |
| +14 | high | LANG_CREDENTIAL | Asks for credentials or account details. Matched 3 phrase(s). | T1598.003 |
| +12 | medium | URL_PUNYCODE | Link host is internationalised (punycode). xn-- hosts can hide look-alike characters. | T1566.002, T1204.001 |
| +8 | medium | LANG_URGENCY | Pressure / urgency wording. Matched 2 phrase(s). | - |
| +5 | low | AUTH_DKIM_NONE | DKIM result: none. There is no valid signature that proves the message was not changed and came from the signing domain. | T1672 |

Total: **157** raw points, clamped to 0-100 = **100**.

## MITRE ATT&CK mapping

- T1204.001 User Execution: Malicious Link (Execution)
- T1566.002 Phishing: Spearphishing Link (Initial Access)
- T1583.001 Acquire Infrastructure: Domains (Resource Development)
- T1598.003 Phishing for Information: Spearphishing Link (Reconnaissance)
- T1656 Impersonation (Defense Evasion)
- T1672 Email Spoofing (Defense Evasion)

## Live DNS lookup (SPF / DMARC)

Skipped: skipped: this network answers A lookups but not TXT lookups (canary gmail.com had no SPF record), so results would be wrong

## Recommended actions

1. **Contain:** pull the message from all mailboxes (search by sender, subject and message-id) and quarantine it.
2. **Block:** add the defanged domains and URLs in iocs.csv to the web proxy and DNS filter. Open the links only in a sandbox.
3. **Report the lookalike domain** to the registrar's abuse contact and the mail provider. Check whether my own domain has a strict DMARC policy.
4. **Find out who was reached:** list every recipient, and check proxy and DNS logs for anyone who visited the links. If someone clicked or typed a password, reset it and revoke sessions.
5. **Tell the user:** send the reporter a short thank-you and what to do next (see docs/PLAYBOOK.md).
