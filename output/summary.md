# Phishing triage summary

All 13 messages are SYNTHETIC samples (reserved domains, TEST-NET IPs, harmless placeholder attachments).

| Email | Scenario | Score | Verdict | Expected | Match |
|---|---|---:|---|---|---|
| [01_phish_credential_harvest](reports/01_phish_credential_harvest.md) | Credential harvest (fake Microsoft 365 password expiry) | 100 | phishing | phishing | yes |
| [02_phish_invoice_html_attachment](reports/02_phish_invoice_html_attachment.md) | Invoice lure with an HTML attachment that is a fake login page | 84 | phishing | phishing | yes |
| [03_phish_bec_ceo_fraud](reports/03_phish_bec_ceo_fraud.md) | CEO fraud / BEC from a free mail account | 70 | phishing | phishing | yes |
| [04_phish_lookalike_domain](reports/04_phish_lookalike_domain.md) | Lookalike domain of my own organisation (examp1e-hr.test) with passing authentication | 89 | phishing | phishing | yes |
| [05_phish_invoice_macro_vendor_compromise](reports/05_phish_invoice_macro_vendor_compromise.md) | Macro document from a taken-over vendor mailbox, authentication passes | 33 | suspicious | suspicious | yes |
| [06_phish_idn_homoglyph](reports/06_phish_idn_homoglyph.md) | IDN homoglyph domain (Cyrillic a) pretending to be Apple ID | 100 | phishing | phishing | yes |
| [07_phish_parcel_ip_shortener](reports/07_phish_parcel_ip_shortener.md) | Parcel notice with raw-IP link, shortener, user@host trick and a forged Authentication-Results header | 100 | phishing | phishing | yes |
| [08_legit_internal_meeting](reports/08_legit_internal_meeting.md) | Normal internal meeting mail | 0 | likely legit | likely legit | yes |
| [09_legit_newsletter_esp](reports/09_legit_newsletter_esp.md) | Newsletter sent through a mailing service (third-party Return-Path, aligned DKIM) | 0 | likely legit | likely legit | yes |
| [10_legit_receipt_pdf](reports/10_legit_receipt_pdf.md) | Receipt with a PDF attachment | 0 | likely legit | likely legit | yes |
| [11_borderline_promo_shortener](reports/11_borderline_promo_shortener.md) | Pushy marketing mail: not an attack, but worth a human look | 43 | suspicious | suspicious | yes |
| [12_dkim_signed_ok](reports/12_dkim_signed_ok.md) | Internal payment confirmation, self-signed with DKIM (key generated for the demo) | 0 | likely legit | likely legit | yes |
| [13_dkim_body_tampered](reports/13_dkim_body_tampered.md) | Same message with the bank details changed AFTER signing: DKIM must fail | 38 | suspicious | suspicious | yes |

**13 of 13 verdicts match what I expected when I wrote the samples.**

Honest note: I wrote these samples and I tuned the weights while building the tool, so this shows the rules work the way I designed them. It is not a measure of how it would do on real mail.

## Verdicts by ground truth

| Ground truth | phishing | suspicious | likely legit |
|---|---:|---:|---:|
| phishing | 6 | 2 | 0 |
| legit | 0 | 0 | 4 |
| benign-marketing | 0 | 1 | 0 |

## MITRE ATT&CK techniques seen

| Technique | Name | Tactic | Emails |
|---|---|---|---:|
| T1027.006 | Obfuscated Files or Information: HTML Smuggling | Defense Evasion | 1 |
| T1036.007 | Masquerading: Double File Extension | Defense Evasion | 1 |
| T1204.001 | User Execution: Malicious Link | Execution | 7 |
| T1204.002 | User Execution: Malicious File | Execution | 2 |
| T1566.001 | Phishing: Spearphishing Attachment | Initial Access | 2 |
| T1566.002 | Phishing: Spearphishing Link | Initial Access | 5 |
| T1583.001 | Acquire Infrastructure: Domains | Resource Development | 4 |
| T1585.002 | Establish Accounts: Email Accounts | Resource Development | 1 |
| T1598.003 | Phishing for Information: Spearphishing Link | Reconnaissance | 3 |
| T1656 | Impersonation | Defense Evasion | 8 |
| T1672 | Email Spoofing | Defense Evasion | 5 |

## Optional checks

- Live DNS lookup (dnspython): skipped: this network answers A lookups but not TXT lookups (canary gmail.com had no SPF record), so results would be wrong
