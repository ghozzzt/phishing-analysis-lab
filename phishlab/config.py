"""All the tunable settings in one place: brands, word lists and score thresholds."""

# --- The organisation the mailbox belongs to (synthetic) -------------------------------
ORG_DOMAIN = "example.com"
PROTECTED_DOMAINS = {"example.com"}
TRUSTED_AUTHSERV = {"mx.example.com"}          # the only host whose Authentication-Results I trust
TRUSTED_GATEWAY_HOSTS = {"mx.example.com"}     # the hop added by my own mail gateway
EXECUTIVES = {"dana whitfield": "CEO", "marcus reyes": "CFO"}   # made-up names

# --- Brands people like to impersonate: display-name keyword -> real domain -----------------
BRAND_NAMES = {
    "microsoft": "microsoft.com", "office 365": "microsoft.com", "paypal": "paypal.com",
    "amazon": "amazon.com", "google": "google.com", "apple": "apple.com",
    "docusign": "docusign.com", "dropbox": "dropbox.com", "linkedin": "linkedin.com",
    "netflix": "netflix.com", "chase": "chase.com", "bank of america": "bankofamerica.com",
    "wells fargo": "wellsfargo.com", "dhl": "dhl.com", "fedex": "fedex.com",
    "usps": "usps.com", "github": "github.com", "adobe": "adobe.com", "zoom": "zoom.us",
}
# domains that lookalike checks compare against (brands plus the organisation itself)
LOOKALIKE_TARGETS = sorted(set(BRAND_NAMES.values()) | PROTECTED_DOMAINS)

FREEMAIL_DOMAINS = {
    "gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "aol.com", "proton.me",
    "icloud.com", "mail.com", "gmx.com",
    "freemail.test",   # the free mail provider used by the synthetic samples
}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
                  "cutt.ly", "rb.gy", "shrt.test"}   # shrt.test is the shortener in my samples
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf",
                   "work", "support", "rest", "cfd", "sbs"}
# file extensions I treat as risky in an email attachment
RISKY_EXTENSIONS = {
    "exe": "program", "scr": "program", "com": "program", "msi": "installer", "bat": "script",
    "cmd": "script", "ps1": "script", "vbs": "script", "js": "script", "jse": "script",
    "wsf": "script", "jar": "program", "lnk": "shortcut", "iso": "disk image",
    "img": "disk image", "vhd": "disk image", "hta": "script", "reg": "registry file",
    "docm": "macro-enabled document", "xlsm": "macro-enabled document",
    "pptm": "macro-enabled document", "dotm": "macro-enabled document",
    "html": "HTML file (HTML smuggling / fake login page)",
    "htm": "HTML file (HTML smuggling / fake login page)",
    "svg": "SVG (can carry scripts)", "one": "OneNote (can embed scripts)",
}
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "gz", "tar", "cab"}
DOC_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "csv"}

# --- Language lexicon: category -> phrases (regexes, matched case-insensitively) -------------
LEXICON = {
    "urgency": [
        r"\burgent(ly)?\b", r"\bimmediately\b", r"\basap\b", r"\bwithin (the next )?\d+ ?(hours|hrs|minutes)\b",
        r"\bexpires? (today|tonight|soon|in \d+)", r"\bfinal (notice|warning|reminder)\b",
        r"\blast chance\b", r"\bact now\b", r"\bright away\b", r"\bbefore it'?s too late\b",
        r"\baccount (will be )?(suspended|locked|closed|disabled)\b", r"\bexpires? in 24 hours\b",
    ],
    "credential": [
        r"\bverify your (account|identity|password|email)\b", r"\bconfirm your (account|identity|password)\b",
        r"\bkeep (my|your) password\b", r"\bpassword (will )?expire", r"\bsign[- ]?in to (continue|view|keep|review)\b",
        r"\bre-?enter your\b", r"\bupdate your (payment|billing|account|password)\b",
        r"\bunusual (sign-?in|activity|login)\b", r"\bsecurity alert\b",
    ],
    "financial": [
        r"\bwire transfer\b", r"\bgift cards?\b", r"\bpayment (is )?(overdue|due|pending)\b",
        r"\bbank (details|account) (has |have )?changed\b", r"\bnew bank details\b",
        r"\boutstanding invoice\b", r"\bremittance\b", r"\bpurchase order\b", r"\bpay(ing)? (a |the )?vendor\b",
        r"\bprocess (a |the )?payment\b", r"\binvoice\b", r"\bnew account\b",
    ],
    "secrecy": [
        r"\bkeep (this|it) (confidential|between us|quiet)\b", r"\bdon'?t (tell|share|discuss)\b",
        r"\bare you (at your desk|available)\b", r"\bi'?m (in a meeting|traveling|travelling)\b",
        r"\bcan'?t (talk|take calls?)\b", r"\bquick favou?r\b", r"\bonly (reach|contact) me (by|via) email\b",
    ],
    "lure": [
        r"\benable (content|editing|macros?)\b", r"\bclaim your (reward|prize|refund)\b",
        r"\byou('ve| have) (won|been selected)\b", r"\bclick (here|the (link|button) below)\b",
        r"\bopen the attached\b", r"\bview (the )?(attached|document)\b",
    ],
}
# category -> (points per distinct phrase, cap)
LANGUAGE_WEIGHTS = {"urgency": (4, 12), "credential": (6, 14), "financial": (4, 12),
                    "secrecy": (6, 14), "lure": (5, 12)}
LANGUAGE_TOTAL_CAP = 30

# --- Verdict thresholds -------------------------------------------------------------------------
PHISHING_THRESHOLD = 60
SUSPICIOUS_THRESHOLD = 30
