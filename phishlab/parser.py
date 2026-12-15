"""Read an .eml file into a plain Python structure.

Nothing here decides if the mail is bad. It only extracts facts: headers, the Received chain,
who it claims to be from, authentication results, links and attachments.
"""
import email
import re
from dataclasses import dataclass, field
from datetime import datetime
from email import policy
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Optional

from .util import registered_domain, sha256_bytes

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


# ---------------------------------------------------------------- data classes
@dataclass
class Hop:
    index: int                      # 1 = the earliest hop (bottom Received header)
    raw: str
    from_host: str = ""
    from_ip: str = ""
    by_host: str = ""
    protocol: str = ""
    timestamp: Optional[datetime] = None
    delay_s: Optional[float] = None  # seconds since the previous hop
    trusted: bool = False            # added by my own gateway, so I can believe it


@dataclass
class AuthResult:
    method: str                      # spf, dkim, dmarc ...
    result: str                      # pass, fail, softfail, none ...
    props: dict = field(default_factory=dict)
    comment: str = ""


@dataclass
class AuthHeader:
    authserv_id: str
    results: list
    raw: str


@dataclass
class UrlRef:
    url: str
    host: str
    source: str                      # text | html-a | html-form | html-img
    display_text: str = ""


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    magic: str                       # what the first bytes say the file really is
    text_sample: str = ""            # first bytes of text-like files (for HTML attachment checks)


@dataclass
class ParsedEmail:
    email_id: str
    path: str
    subject: str = ""
    date: str = ""
    headers: list = field(default_factory=list)       # [(name, value)] in original order
    from_name: str = ""
    from_addr: str = ""
    from_domain: str = ""
    return_path: str = ""
    return_path_domain: str = ""
    reply_to: list = field(default_factory=list)
    reply_to_domains: list = field(default_factory=list)
    to: list = field(default_factory=list)
    message_id: str = ""
    message_id_domain: str = ""
    list_unsubscribe: bool = False
    x_mailer: str = ""
    hops: list = field(default_factory=list)
    auth_headers: list = field(default_factory=list)
    received_spf: str = ""
    dkim_signatures: list = field(default_factory=list)   # [{d, s, a}]
    urls: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    body_text: str = ""
    raw_bytes: bytes = b""
    synthetic: bool = False


# ---------------------------------------------------------------- html
class _HtmlCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchors = []          # (href, display_text)
        self.forms = []            # action urls
        self.images = []           # (src, width, height)
        self.has_password_input = False
        self.text_parts = []
        self._cur_href = None
        self._cur_text = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a" and a.get("href"):
            self._cur_href, self._cur_text = a["href"], []
        elif tag == "form":
            self.forms.append(a.get("action", ""))
        elif tag == "img" and a.get("src"):
            self.images.append((a["src"], a.get("width", ""), a.get("height", "")))
        elif tag == "input" and (a.get("type", "").lower() == "password"):
            self.has_password_input = True

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._cur_href is not None:
            self.anchors.append((self._cur_href, " ".join("".join(self._cur_text).split())))
            self._cur_href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text_parts.append(data)
        if self._cur_href is not None:
            self._cur_text.append(data)


def host_of(url: str) -> str:
    m = re.match(r"^[a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?([^/?#:]+)", url.strip(), re.I)
    return m.group(1).lower().strip(".") if m else ""


def userinfo_of(url: str) -> str:
    m = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#]*)@", url.strip(), re.I)
    return m.group(1) if m else ""


# ---------------------------------------------------------------- headers
def _clean(s) -> str:
    return " ".join(str(s or "").split())


def parse_received(values) -> list:
    """values are the Received headers top to bottom. Returns hops oldest first."""
    hops = []
    for raw in reversed(values):
        txt = _clean(raw)
        hop = Hop(index=len(hops) + 1, raw=txt)
        m = re.search(r"\bfrom\s+(\S+)", txt, re.I)
        if m:
            hop.from_host = m.group(1).strip("()")
        m = re.search(r"\[([0-9a-fA-F:.]+)\]", txt)
        if m:
            hop.from_ip = m.group(1)
        m = re.search(r"\bby\s+(\S+)", txt, re.I)
        if m:
            hop.by_host = m.group(1).strip("()")
        m = re.search(r"\bwith\s+(\S+)", txt, re.I)
        if m:
            hop.protocol = m.group(1)
        if ";" in txt:
            try:
                hop.timestamp = parsedate_to_datetime(txt.rsplit(";", 1)[1].strip())
            except (TypeError, ValueError):
                hop.timestamp = None
        hops.append(hop)
    for prev, cur in zip(hops, hops[1:]):
        if prev.timestamp and cur.timestamp:
            cur.delay_s = (cur.timestamp - prev.timestamp).total_seconds()
    return hops


def parse_auth_results(raw: str) -> AuthHeader:
    """Authentication-Results: mx.example.com; spf=pass (...) smtp.mailfrom=a.test; dkim=pass header.d=a.test; ..."""
    text = _clean(raw)
    pieces = [p.strip() for p in text.split(";") if p.strip()]
    authserv = pieces[0].split()[0] if pieces else ""
    results = []
    for piece in pieces[1:]:
        comments = " ".join(re.findall(r"\(([^)]*)\)", piece))
        body = re.sub(r"\([^)]*\)", " ", piece)
        m = re.match(r"\s*([a-z0-9_-]+)\s*=\s*([a-z0-9_-]+)(.*)$", body, re.I)
        if not m:
            continue
        method, result, rest = m.group(1).lower(), m.group(2).lower(), m.group(3)
        props = {k.lower(): v.strip('"<>') for k, v in re.findall(r"([a-z0-9_.-]+)\s*=\s*(\"[^\"]*\"|\S+)", rest, re.I)}
        results.append(AuthResult(method=method, result=result, props=props, comment=comments))
    return AuthHeader(authserv_id=authserv.lower(), results=results, raw=text)


def _magic(data: bytes) -> str:
    sigs = [(b"%PDF", "pdf"), (b"PK\x03\x04", "zip/ooxml"), (b"MZ", "windows-executable"),
            (b"\xd0\xcf\x11\xe0", "ole2-office"), (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"),
            (b"Rar!", "rar"), (b"7z\xbc\xaf", "7z"), (b"GIF8", "gif")]
    for sig, name in sigs:
        if data.startswith(sig):
            return name
    head = data[:512].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<form", b"<script")):
        return "html"
    try:
        data[:512].decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


def _addr_list(values):
    pairs = getaddresses([str(v) for v in values])
    return [(n, a.lower()) for n, a in pairs if a]


# ---------------------------------------------------------------- main entry
def parse_eml(path) -> ParsedEmail:
    path = Path(path)
    raw = path.read_bytes()
    msg = email.message_from_bytes(raw, policy=policy.default)
    p = ParsedEmail(email_id=path.stem, path=str(path), raw_bytes=raw)
    p.headers = [(k, _clean(v)) for k, v in msg.items()]
    p.subject = _clean(msg.get("Subject", ""))
    p.date = _clean(msg.get("Date", ""))
    p.synthetic = any(k.lower() == "x-synthetic-sample" for k, _ in p.headers)

    frm = _addr_list(msg.get_all("From", []))
    if frm:
        p.from_name, p.from_addr = frm[0][0].strip(), frm[0][1]
        p.from_domain = p.from_addr.rsplit("@", 1)[-1] if "@" in p.from_addr else ""
    rp = _addr_list(msg.get_all("Return-Path", []))
    if rp:
        p.return_path = rp[0][1]
        p.return_path_domain = p.return_path.rsplit("@", 1)[-1] if "@" in p.return_path else ""
    rt = _addr_list(msg.get_all("Reply-To", []))
    p.reply_to = [a for _, a in rt]
    p.reply_to_domains = [a.rsplit("@", 1)[-1] for a in p.reply_to if "@" in a]
    p.to = [a for _, a in _addr_list(msg.get_all("To", []))]
    p.message_id = _clean(msg.get("Message-ID", "")).strip("<>")
    p.message_id_domain = p.message_id.rsplit("@", 1)[-1].lower() if "@" in p.message_id else ""
    p.list_unsubscribe = msg.get("List-Unsubscribe") is not None
    p.x_mailer = _clean(msg.get("X-Mailer", "") or msg.get("User-Agent", ""))
    p.received_spf = _clean(msg.get("Received-SPF", ""))

    p.hops = parse_received(msg.get_all("Received", []))
    from .config import TRUSTED_GATEWAY_HOSTS
    for hop in p.hops:
        hop.trusted = hop.by_host.lower() in TRUSTED_GATEWAY_HOSTS and hop is p.hops[-1]
    p.auth_headers = [parse_auth_results(v) for v in msg.get_all("Authentication-Results", [])]
    for sig in msg.get_all("DKIM-Signature", []):
        tags = dict(re.findall(r"\b([a-z]+)=([^;]*)", _clean(sig)))
        p.dkim_signatures.append({"d": tags.get("d", "").strip().lower(), "s": tags.get("s", "").strip(),
                                  "a": tags.get("a", "").strip(), "raw": str(sig)})

    # ---- body, links, attachments
    text_chunks, seen = [], set()

    def add_url(url, source, display=""):
        url = url.strip().rstrip(".,;")
        key = (url, source, display)
        if url and key not in seen:
            seen.add(key)
            p.urls.append(UrlRef(url=url, host=host_of(url), source=source, display_text=display))

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        filename = part.get_filename()
        disp = (part.get_content_disposition() or "").lower()
        if filename or disp == "attachment":
            data = part.get_payload(decode=True) or b""
            magic = _magic(data)
            sample = data[:4000].decode("utf-8", "replace") if magic in ("html", "text") else ""
            p.attachments.append(Attachment(filename=filename or "(unnamed)", content_type=ctype,
                                            size=len(data), sha256=sha256_bytes(data), magic=magic,
                                            text_sample=sample))
            continue
        if ctype == "text/plain":
            body = part.get_content()
            text_chunks.append(body)
            for u in URL_RE.findall(body):
                add_url(u, "text")
        elif ctype == "text/html":
            html = part.get_content()
            c = _HtmlCollector()
            c.feed(html)
            text_chunks.append(" ".join(" ".join(c.text_parts).split()))
            for href, shown in c.anchors:
                if re.match(r"^https?://", href, re.I):
                    add_url(href, "html-a", shown)
            for action in c.forms:
                if action:
                    add_url(action, "html-form")
            for src, w, h in c.images:
                if re.match(r"^https?://", src, re.I):
                    add_url(src, "html-img", "%sx%s" % (w, h) if (w or h) else "")
            if c.has_password_input:
                text_chunks.append("[html body contains a password field]")
    p.body_text = "\n".join(text_chunks)
    return p
