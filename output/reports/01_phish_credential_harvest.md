# Triage report: 01_phish_credential_harvest

> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged.

## Verdict

| | |
|---|---|
| **Verdict** | **PHISHING** |
| **Risk score** | 100 / 100 (raw 173) |
| Thresholds | phishing at 60 or more, suspicious at 30 or more |

## Who is it from?

| Field | Value |
|---|---|
| Subject | Action required: your password expires in 24 hours |
| Date | Thu, 03 Dec 2026 14:02:11 +0000 |
| From (display name) | Microsoft 365 Security |
| From (address) | security-noreply[@]micros0ft-365[.]test |
| Return-Path | security-noreply[@]micros0ft-365[.]test |
| Reply-To | (none) |
| To | jordan.lee@example.com |
| Message-ID | 8f1c2a@relay-12.micros0ft-365.test |

## Authentication (from my gateway: mx.example.com)

| Check | Reported result | Domain checked | Aligned with From? |
|---|---|---|---|
| SPF | softfail | micros0ft-365.test | no |
| DKIM | none | - | no |
| DMARC | fail (p=none) | micros0ft-365[.]test | I re-computed: fail |

## Received chain (oldest first)

Only the last hop was written by my own gateway. Earlier hops are claims by the sender and can be forged.

| # | From host | From IP | By | Time | Delay | Trust |
|---|---|---|---|---|---|---|
| 1 | relay-12[.]micros0ft-365[.]test | 198[.]51[.]100[.]23 | smtp-in[.]hosting-a[.]invalid | 2026-12-03T14:02:10+00:00 | - | claimed |
| 2 | smtp-in[.]hosting-a[.]invalid | 198[.]51[.]100[.]40 | mx[.]example[.]com | 2026-12-03T09:02:14-05:00 | +4 s | my gateway |

## Links

| Where | Text shown | Real destination (defanged) |
|---|---|---|
| text | - | hxxp://login[.]micros0ft-365[.]test/verify?user=jordan.lee%40example.com |
| html-a | hxxps://account[.]microsoft[.]com/password/keep | hxxp://login[.]micros0ft-365[.]test/verify?user=jordan.lee%40example.com |
| html-a | Keep my password | hxxp://login[.]micros0ft-365[.]test/verify?user=jordan.lee%40example.com |

## Attachments

No attachments.

## Lookalike / homoglyph domains

| Where | Domain (defanged) | Imitates | Technique |
|---|---|---|---|
| From | micros0ft-365[.]test | microsoft.com | character substitution (inside a longer name) |
| URL | login[.]micros0ft-365[.]test | microsoft.com | character substitution (inside a longer name) |

## Language

- **urgency:** 'immediately', 'expires in 24', 'account will be suspended', 'expires in 24 hours'
- **credential:** 'verify your account', 'keep my password', 'password expire'

## Findings and score

| Points | Severity | Rule | What I found | ATT&CK |
|---:|---|---|---|---|
| +30 | high | ID_LOOKALIKE_SENDER | From domain imitates microsoft.com. character substitution (inside a longer name): 'micros0ft' inside 'micros0ft-365' imitates 'microsoft' | T1583.001, T1656 |
| +28 | high | URL_LOOKALIKE | Link goes to a lookalike domain. hxxp://login[.]micros0ft-365[.]test/verify?user=jordan.lee%40example.com imitates microsoft.com (character substitution (inside a longer name)); hxxp://login[.]micros0ft-365[.]test/verify?user=jordan.lee%40example.com imitates microsoft.com (character substitution (inside a longer name)); hxxp://login[.]micros0ft-365[.]test/verify?user=jordan.lee%40example.com imitates microsoft.com (character substitution (inside a longer name)) | T1566.002, T1204.001, T1583.001 |
| +25 | high | AUTH_DMARC_FAIL | DMARC result: fail. Neither SPF nor DKIM passed in alignment with the From domain (policy: none). | T1672 |
| +25 | high | URL_DISPLAY_MISMATCH | Link text shows one site, the link goes to another. 1 link(s) where the text a person reads is a different domain from the real href. | T1566.002, T1204.001 |
| +20 | high | ID_DISPLAY_NAME_BRAND | Display name claims a brand the domain doesn't own. The name says 'Microsoft 365 Security' but the address is on micros0ft-365.test, not microsoft.com. | T1656 |
| +14 | high | LANG_CREDENTIAL | Asks for credentials or account details. Matched 3 phrase(s). | T1598.003 |
| +12 | medium | LANG_URGENCY | Pressure / urgency wording. Matched 4 phrase(s). | - |
| +8 | medium | AUTH_SPF_SOFTFAIL | SPF result: softfail. The sending server is not authorised by the domain's SPF record (or there is no record). | T1672 |
| +6 | low | URL_HTTP_LOGIN | Login-style link without HTTPS. A sign-in or verify page over plain http is a red flag. | T1566.002, T1204.001 |
| +5 | low | AUTH_DKIM_NONE | DKIM result: none. There is no valid signature that proves the message was not changed and came from the signing domain. | T1672 |

Total: **173** raw points, clamped to 0-100 = **100**.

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
