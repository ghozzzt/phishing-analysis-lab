# Triage report: 11_borderline_promo_shortener

> SYNTHETIC SAMPLE. Domains are reserved (.test, .invalid, example.com) and all URLs below are defanged.

## Verdict

| | |
|---|---|
| **Verdict** | **SUSPICIOUS** |
| **Risk score** | 43 / 100 (raw 43) |
| Thresholds | phishing at 60 or more, suspicious at 30 or more |

## Who is it from?

| Field | Value |
|---|---|
| Subject | Your reward expires today!! |
| Date | Sat, 12 Dec 2026 12:02:00 +0000 |
| From (display name) | Deals Weekly |
| From (address) | promo[@]deals-mail[.]test |
| Return-Path | promo[@]deals-mail[.]test |
| Reply-To | (none) |
| To | jordan.lee@example.com |
| Message-ID | p8821@deals-mail.test |

## Authentication (from my gateway: mx.example.com)

| Check | Reported result | Domain checked | Aligned with From? |
|---|---|---|---|
| SPF | softfail | deals-mail.test | no |
| DKIM | none | - | no |
| DMARC | none (p=none) | deals-mail[.]test | I re-computed: fail |

## Received chain (oldest first)

Only the last hop was written by my own gateway. Earlier hops are claims by the sender and can be forged.

| # | From host | From IP | By | Time | Delay | Trust |
|---|---|---|---|---|---|---|
| 1 | bulk[.]deals-mail[.]test | 203[.]0[.]113[.]200 | mx[.]example[.]com | 2026-12-12T12:02:05-05:00 | - | my gateway |

## Links

| Where | Text shown | Real destination (defanged) |
|---|---|---|
| text | - | hxxp://shrt[.]test/R7q2 |
| html-a | Claim reward | hxxp://shrt[.]test/R7q2 |

## Attachments

No attachments.

## Lookalike / homoglyph domains

None found.

## Language

- **urgency:** 'expires today'
- **lure:** 'claim your reward', 'you've been selected'

## Findings and score

| Points | Severity | Rule | What I found | ATT&CK |
|---:|---|---|---|---|
| +10 | medium | LANG_LURE | Lure wording (enable content, claim reward ...). Matched 2 phrase(s). | T1204.001 |
| +8 | medium | AUTH_SPF_SOFTFAIL | SPF result: softfail. The sending server is not authorised by the domain's SPF record (or there is no record). | T1672 |
| +8 | low | AUTH_DMARC_NONE | No DMARC result. The From domain has no DMARC policy I can evaluate, so spoofing it is not blocked. | T1672 |
| +8 | medium | URL_SHORTENER | Link uses a URL shortener. The destination is hidden until clicked. Expand it in a sandbox before trusting it. | T1566.002, T1204.001 |
| +5 | low | AUTH_DKIM_NONE | DKIM result: none. There is no valid signature that proves the message was not changed and came from the signing domain. | T1672 |
| +4 | medium | LANG_URGENCY | Pressure / urgency wording. Matched 1 phrase(s). | - |

Total: **43** raw points, clamped to 0-100 = **43**.

## MITRE ATT&CK mapping

- T1204.001 User Execution: Malicious Link (Execution)
- T1566.002 Phishing: Spearphishing Link (Initial Access)
- T1672 Email Spoofing (Defense Evasion)

## Live DNS lookup (SPF / DMARC)

Skipped: skipped: this network answers A lookups but not TXT lookups (canary gmail.com had no SPF record), so results would be wrong

## Recommended actions

1. **Escalate to a Tier 2 analyst** for a second opinion before closing. Suspicious means the evidence is mixed.
2. **Contain:** pull the message from all mailboxes (search by sender, subject and message-id) and quarantine it.
3. **Block:** add the defanged domains and URLs in iocs.csv to the web proxy and DNS filter. Open the links only in a sandbox.
4. **Find out who was reached:** list every recipient, and check proxy and DNS logs for anyone who visited the links. If someone clicked or typed a password, reset it and revoke sessions.
5. **Tell the user:** send the reporter a short thank-you and what to do next (see docs/PLAYBOOK.md).
