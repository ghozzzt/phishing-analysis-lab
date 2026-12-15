# Triage report: 04_phish_lookalike_domain

> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged.

## Verdict

| | |
|---|---|
| **Verdict** | **PHISHING** |
| **Risk score** | 89 / 100 (raw 89) |
| Thresholds | phishing at 60 or more, suspicious at 30 or more |

## Who is it from?

| Field | Value |
|---|---|
| Subject | Action required: confirm your direct deposit details today |
| Date | Tue, 08 Dec 2026 09:05:00 +0000 |
| From (display name) | HR Payroll |
| From (address) | payroll[@]examp1e-hr[.]test |
| Return-Path | payroll[@]examp1e-hr[.]test |
| Reply-To | (none) |
| To | jordan.lee@example.com |
| Message-ID | e5512b@examp1e-hr.test |

## Authentication (from my gateway: mx.example.com)

| Check | Reported result | Domain checked | Aligned with From? |
|---|---|---|---|
| SPF | pass | examp1e-hr.test | yes |
| DKIM | pass | examp1e-hr.test | yes |
| DMARC | pass (p=none) | examp1e-hr[.]test | I re-computed: pass |

Local DKIM re-check (dkimpy, key from the local folder): **skipped**. no public key available for s1._domainkey.examp1e-hr.test (sample is synthetic, so none is published)

## Received chain (oldest first)

Only the last hop was written by my own gateway. Earlier hops are claims by the sender and can be forged.

| # | From host | From IP | By | Time | Delay | Trust |
|---|---|---|---|---|---|---|
| 1 | mail[.]examp1e-hr[.]test | 203[.]0[.]113[.]120 | relay[.]examp1e-hr[.]test | 2026-12-08T14:04:50+00:00 | - | claimed |
| 2 | relay[.]examp1e-hr[.]test | 203[.]0[.]113[.]120 | mx[.]example[.]com | 2026-12-08T09:05:02-05:00 | +12 s | my gateway |

## Links

| Where | Text shown | Real destination (defanged) |
|---|---|---|
| text | - | hxxp://benefits[.]examp1e-hr[.]test/login |
| html-a | hxxps://hr[.]example[.]com/benefits | hxxp://benefits[.]examp1e-hr[.]test/login |

## Attachments

No attachments.

## Lookalike / homoglyph domains

| Where | Domain (defanged) | Imitates | Technique |
|---|---|---|---|
| From | examp1e-hr[.]test | example.com | character substitution (inside a longer name) |
| URL | benefits[.]examp1e-hr[.]test | example.com | character substitution (inside a longer name) |

## Language

No pressure, credential or payment wording found.

## Findings and score

| Points | Severity | Rule | What I found | ATT&CK |
|---:|---|---|---|---|
| +30 | high | ID_LOOKALIKE_SENDER | From domain imitates example.com. character substitution (inside a longer name): 'examp1e' inside 'examp1e-hr' imitates 'example' | T1583.001, T1656 |
| +28 | high | URL_LOOKALIKE | Link goes to a lookalike domain. hxxp://benefits[.]examp1e-hr[.]test/login imitates example.com (character substitution (inside a longer name)); hxxp://benefits[.]examp1e-hr[.]test/login imitates example.com (character substitution (inside a longer name)) | T1566.002, T1204.001, T1583.001 |
| +25 | high | URL_DISPLAY_MISMATCH | Link text shows one site, the link goes to another. 1 link(s) where the text a person reads is a different domain from the real href. | T1566.002, T1204.001 |
| +6 | low | URL_HTTP_LOGIN | Login-style link without HTTPS. A sign-in or verify page over plain http is a red flag. | T1566.002, T1204.001 |

Total: **89** raw points, clamped to 0-100 = **89**.

## MITRE ATT&CK mapping

- T1204.001 User Execution: Malicious Link (Execution)
- T1566.002 Phishing: Spearphishing Link (Initial Access)
- T1583.001 Acquire Infrastructure: Domains (Resource Development)
- T1656 Impersonation (Defense Evasion)

## Live DNS lookup (SPF / DMARC)

Skipped: skipped: this network answers A lookups but not TXT lookups (canary gmail.com had no SPF record), so results would be wrong

## Recommended actions

1. **Contain:** pull the message from all mailboxes (search by sender, subject and message-id) and quarantine it.
2. **Block:** add the defanged domains and URLs in iocs.csv to the web proxy and DNS filter. Open the links only in a sandbox.
3. **Report the lookalike domain** to the registrar's abuse contact and the mail provider. Check whether my own domain has a strict DMARC policy.
4. **Note:** SPF/DKIM/DMARC passed. Passing authentication only proves the sending domain; it does not prove the sender is honest. Consider a compromised or look-alike account.
5. **Find out who was reached:** list every recipient, and check proxy and DNS logs for anyone who visited the links. If someone clicked or typed a password, reset it and revoke sessions.
6. **Tell the user:** send the reporter a short thank-you and what to do next (see docs/PLAYBOOK.md).
