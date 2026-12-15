# Triage report: 07_phish_parcel_ip_shortener

> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged.

## Verdict

| | |
|---|---|
| **Verdict** | **PHISHING** |
| **Risk score** | 100 / 100 (raw 174) |
| Thresholds | phishing at 60 or more, suspicious at 30 or more |

## Who is it from?

| Field | Value |
|---|---|
| Subject | Parcel on hold - confirm delivery address |
| Date | Fri, 11 Dec 2026 21:40:00 +0000 |
| From (display name) | DHL Express |
| From (address) | tracking[@]dhl-parcel-notify[.]test |
| Return-Path | bounce[@]mailer-77[.]invalid |
| Reply-To | (none) |
| To | jordan.lee@example.com |
| Message-ID | 99aa@mailer-77.invalid |

## Authentication (from my gateway: mx.example.com)

| Check | Reported result | Domain checked | Aligned with From? |
|---|---|---|---|
| SPF | fail | mailer-77.invalid | no |
| DKIM | none | - | no |
| DMARC | fail (p=none) | dhl-parcel-notify[.]test | I re-computed: fail |

**Extra Authentication-Results header(s) from untrusted server(s):** mx.mailer-77.invalid. Ignored.

## Received chain (oldest first)

Only the last hop was written by my own gateway. Earlier hops are claims by the sender and can be forged.

| # | From host | From IP | By | Time | Delay | Trust |
|---|---|---|---|---|---|---|
| 1 | bulk-3[.]mailer-77[.]invalid | 192[.]0[.]2[.]150 | edge[.]mailer-77[.]invalid | 2026-12-11T21:40:00+00:00 | - | claimed |
| 2 | edge[.]mailer-77[.]invalid | 192[.]0[.]2[.]150 | relay2[.]mailer-77[.]invalid | 2026-12-11T20:55:00+00:00 | -2700 s | claimed |
| 3 | relay2[.]mailer-77[.]invalid | 192[.]0[.]2[.]151 | mx[.]example[.]com | 2026-12-11T16:41:03-05:00 | +2763 s | my gateway |

## Links

| Where | Text shown | Real destination (defanged) |
|---|---|---|
| text | - | hxxp://203[.]0[.]113[.]45/track?id=88231 |
| text | - | hxxp://shrt[.]test/Xa91 |
| text | - | hxxp://express-track[.]test[@]203[.]0[.]113[.]45/help |
| html-a | Track your parcel | hxxp://203[.]0[.]113[.]45/track?id=88231 |
| html-a | Confirm address | hxxp://shrt[.]test/Xa91 |
| html-a | Support | hxxp://express-track[.]test[@]203[.]0[.]113[.]45/help |
| html-img | 1x1 | hxxp://203[.]0[.]113[.]45/p.gif |

## Attachments

No attachments.

## Lookalike / homoglyph domains

| Where | Domain (defanged) | Imitates | Technique |
|---|---|---|---|
| From | dhl-parcel-notify[.]test | dhl.com | brand keyword in domain |

## Language

- **urgency:** 'within 24 hours'

## Findings and score

| Points | Severity | Rule | What I found | ATT&CK |
|---:|---|---|---|---|
| +30 | high | ID_LOOKALIKE_SENDER | From domain imitates dhl.com. brand keyword in domain: 'dhl-parcel-notify' contains the brand name 'dhl' but belongs to dhl-parcel-notify.test | T1583.001, T1656 |
| +25 | high | AUTH_DMARC_FAIL | DMARC result: fail. Neither SPF nor DKIM passed in alignment with the From domain (policy: none). | T1672 |
| +20 | high | ID_DISPLAY_NAME_BRAND | Display name claims a brand the domain doesn't own. The name says 'DHL Express' but the address is on dhl-parcel-notify.test, not dhl.com. | T1656 |
| +20 | high | URL_USERINFO | Link hides its real host behind user@host. Everything before the @ is ignored by the browser. The real host comes after it. | T1566.002, T1204.001 |
| +15 | high | AUTH_SPF_FAIL | SPF result: fail. The sending server is not authorised by the domain's SPF record (or there is no record). | T1672 |
| +15 | high | URL_IP_LITERAL | Link uses a raw IP address instead of a domain. Real companies almost never send people to an IP address. | T1566.002, T1204.001 |
| +12 | medium | AUTH_EXTRA_HEADER | Extra Authentication-Results header from an unknown server. Attackers can add their own 'dmarc=pass' header. Only the header from my own gateway counts. | T1672 |
| +8 | medium | ID_RETURNPATH_MISMATCH | Return-Path differs from From. The envelope sender (mailer-77.invalid) is not the domain shown to the reader (dhl-parcel-notify.test). | T1672 |
| +8 | medium | URL_SHORTENER | Link uses a URL shortener. The destination is hidden until clicked. Expand it in a sandbox before trusting it. | T1566.002, T1204.001 |
| +6 | medium | RCV_TIME_ORDER | Received timestamps go backwards. Hop 2 is dated before hop 1. A forged or badly faked Received header. | T1672 |
| +5 | low | AUTH_DKIM_NONE | DKIM result: none. There is no valid signature that proves the message was not changed and came from the signing domain. | T1672 |
| +4 | low | ID_MSGID_MISMATCH | Message-ID domain differs from From. The software that made the message is not on the From domain. | - |
| +4 | medium | LANG_URGENCY | Pressure / urgency wording. Matched 1 phrase(s). | - |
| +2 | low | URL_TRACKING_PIXEL | Tracking pixel (1x1 image). Tells the sender that I opened the mail. | - |

Total: **174** raw points, clamped to 0-100 = **100**.

## MITRE ATT&CK mapping

- T1204.001 User Execution: Malicious Link (Execution)
- T1566.002 Phishing: Spearphishing Link (Initial Access)
- T1583.001 Acquire Infrastructure: Domains (Resource Development)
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
