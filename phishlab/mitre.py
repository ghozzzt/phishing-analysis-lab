"""MITRE ATT&CK techniques that this tool maps findings to (Enterprise matrix)."""

TECHNIQUES = {
    "T1566": ("Phishing", "Initial Access"),
    "T1566.001": ("Phishing: Spearphishing Attachment", "Initial Access"),
    "T1566.002": ("Phishing: Spearphishing Link", "Initial Access"),
    "T1598.003": ("Phishing for Information: Spearphishing Link", "Reconnaissance"),
    "T1656": ("Impersonation", "Defense Evasion"),
    "T1672": ("Email Spoofing", "Defense Evasion"),
    "T1583.001": ("Acquire Infrastructure: Domains", "Resource Development"),
    "T1585.002": ("Establish Accounts: Email Accounts", "Resource Development"),
    "T1204.001": ("User Execution: Malicious Link", "Execution"),
    "T1204.002": ("User Execution: Malicious File", "Execution"),
    "T1036.007": ("Masquerading: Double File Extension", "Defense Evasion"),
    "T1027.006": ("Obfuscated Files or Information: HTML Smuggling", "Defense Evasion"),
}


def describe(tid: str) -> str:
    name, tactic = TECHNIQUES.get(tid, ("(unknown)", ""))
    return "%s %s (%s)" % (tid, name, tactic)
