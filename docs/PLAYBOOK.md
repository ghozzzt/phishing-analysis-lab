# SOC playbook: reported phishing email

This is the runbook I follow with the triage tool in this repo. The tool does steps 2 to 4 in seconds; a person still makes the call and does the rest. I wrote it as a student from the NIST incident handling life cycle (prepare, detect and analyse, contain, eradicate and recover, learn) and the usual SOC Tier 1 workflow. It is a template to adapt, not my employer's policy.

## 1. Intake: a user reports a message

- The user forwards the email **as an attachment** (.eml) so the headers survive. Plain forwarding strips them.
- Open a ticket. Record who reported it, when, and whether they clicked, opened an attachment or entered a password. Ask this first, because it decides how urgent everything else is.
- Do not open links or attachments on a normal workstation.

## 2. Triage: run the tool

```
python -m phishlab analyze reported/ --out case-1234 --dkim-keys samples/dkim
```

Read the report in this order:

1. **Verdict and score.** Phishing is 60 or more, suspicious 30 to 59, likely legit below 30.
2. **Identity.** Do From, Return-Path and Reply-To belong together? Is the display name a brand or an executive on the wrong domain?
3. **Authentication.** SPF, DKIM and DMARC from *my* gateway only. A pass does not mean safe (a lookalike domain can pass everything).
4. **Received chain.** The last hop is mine; earlier hops are claims. Look for backwards timestamps and the first public IP.
5. **Links.** Compare the text the person sees with where the link really goes. Look for raw IPs, shorteners, punycode and `user@host` tricks.
6. **Attachments.** Real type vs file name, macro or HTML files, and the SHA-256.
7. **Language.** Urgency, secrecy, payment and credential wording.

## 3. Decide

| Verdict | What it means | Action |
|---|---|---|
| likely legit | Aligned authentication and nothing odd | Reply to the reporter, close as benign |
| suspicious | Mixed evidence (for example a vendor mailbox that may be taken over, or pushy marketing) | Hold the message, do not close alone. Escalate to Tier 2 and verify with the sender over another channel |
| phishing | Several strong indicators | Go to step 4 |

## 4. Contain

- Quarantine the message in every mailbox that received it. Search by sender, subject, Message-ID and attachment hash.
- Block the indicators in `output/iocs.csv`: sender domains and addresses at the mail gateway, URLs and domains at the proxy and DNS filter, hashes at the endpoint tool. The file is **defanged** (`hxxp://evil[.]test`), so re-fang it only inside the blocking tool.
- Never block my own domain or a big shared service because of one message. The tool leaves out protected domains and anything judged legit.

## 5. Scope: who was reached, who clicked?

- List all recipients from the gateway logs.
- Check proxy, DNS and EDR logs for visits to the URLs and domains, and for the attachment name or hash running.
- Look at sign-in logs for the reached users: new locations, impossible travel, new inbox rules and OAuth app grants (the first things an attacker does).

## 6. Escalate

Escalate to Tier 2 or the incident lead right away if any of these are true:

- someone entered credentials or opened the attachment
- an executive or Finance team member was targeted, or money or gift cards were requested (BEC)
- the same campaign reached many users, or it came from a real partner mailbox that may be compromised
- the attachment is unknown and may be malware
- you cannot explain a high-severity finding

Include in the escalation: the report, IOC list, recipient list, who clicked, and what was already blocked.

## 7. Remediate

- **Credentials entered:** reset the password, revoke sessions and tokens, check MFA devices, remove unknown inbox rules and app consents.
- **Attachment opened:** isolate the endpoint, collect triage data, and follow the malware playbook.
- **BEC:** Finance verifies by phone using a number from the company directory, and recalls any payment through the bank.
- **Lookalike domain:** report it to the registrar's abuse contact and the mail provider, and consider a takedown request.

## 8. Tell the user

Short and kind. People report more when they get a clear answer.

> **Subject: Thanks for reporting that email**
>
> Thanks for reporting the message "<subject>". You were right to be careful: it was a phishing attempt. We removed it from everyone's mailbox and blocked the sender.
> If you clicked the link or opened the attachment, please tell us now so we can check your account. You will not be in trouble.
> Reminder: when in doubt, use the Report button instead of replying or clicking.

For a false alarm: thank them, explain what made the message safe, and tell them to keep reporting.

## 9. Report and prevent

- Report to the national phishing reporting address where appropriate (in the US, reportphishing@apwg.org and the FTC at reportfraud.ftc.gov) and to the impersonated brand's abuse team.
- Controls to ask for or check:
  - **DMARC at p=reject** with SPF and DKIM aligned on my own domains (this stops direct spoofing of my domain, but not lookalike domains)
  - an **external sender banner**, and rules for display names that match executives
  - **link rewriting and attachment sandboxing** at the gateway; block macro-enabled Office files and HTML attachments from outside
  - **MFA** (phishing-resistant where possible) so a stolen password is not enough
  - **a one-click Report button** and regular phishing exercises
  - register or monitor lookalike versions of my own domain

## 10. Close and learn

- Add the message as a new test case in `samples/` if it taught me something (anonymised).
- Update rules or weights if it was a false positive or a miss, and re-run `pytest`.
- Record time to report, time to contain, and number of users reached.

## MITRE ATT&CK map

| Technique | Where the tool sees it | Playbook step |
|---|---|---|
| T1566.001 Spearphishing Attachment | risky or disguised attachment, HTML login form | 4, 7 |
| T1566.002 Spearphishing Link | display-text mismatch, lookalike, IP or shortener links | 4, 5 |
| T1598.003 Phishing for Information: Spearphishing Link | credential wording, login forms | 5, 7 |
| T1656 Impersonation | brand or executive display name, Reply-To mismatch, BEC wording | 6, 7 |
| T1672 Email Spoofing | SPF/DKIM/DMARC failures, forged Authentication-Results, Return-Path mismatch | 4 |
| T1583.001 Acquire Infrastructure: Domains | lookalike or homoglyph domains | 9 |
| T1585.002 Establish Accounts: Email Accounts | free mail account used for an executive name | 6 |
| T1204.001 / T1204.002 User Execution | the click or the file open the attacker wants | 5, 7 |
| T1036.007 Masquerading: Double File Extension | `invoice.pdf.html` style names | 4 |
| T1027.006 HTML Smuggling | HTML attachment with a login form | 4 |
