"""Build the SYNTHETIC sample emails.

Every message here is invented by me for this lab:
  * sender and link domains are reserved (example.com, .test, .invalid), never real sites
  * IP addresses come from the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
  * the 'attachments' are harmless placeholder files (text, a tiny PDF, a zip with a note in it)
  * every message carries an X-Synthetic-Sample header and a note at the bottom
Run:  python -m phishlab generate-samples
"""
import io
import json
import zipfile
from datetime import datetime, timedelta, timezone
from email import policy
from email.message import EmailMessage
from email.utils import format_datetime
from pathlib import Path

NOTE = "[SYNTHETIC SAMPLE for a security-training lab. Not a real message. No real person, company or site.]"
GATEWAY = "mx.example.com"
VICTIM = "Jordan Lee <jordan.lee@example.com>"
UTC = timezone.utc


def tiny_pdf(text: str) -> bytes:
    body = "BT /F1 18 Tf 72 720 Td (%s) Tj ET" % text
    objs = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        "<< /Length %d >>\nstream\n%s\nendstream" % (len(body), body),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out, offsets = "%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out))
        out += "%d 0 obj\n%s\nendobj\n" % (i, o)
    xref = len(out)
    out += "xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for off in offsets:
        out += "%010d 00000 n \n" % off
    out += "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return out.encode()


def placeholder_docm() -> bytes:
    """A zip file with a note inside. It has NO macro. It only looks like an Office file by name."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for info_name, data in (("SYNTHETIC_SAMPLE.txt", NOTE), ("[Content_Types].xml", "<Types/>")):
            zi = zipfile.ZipInfo(info_name, date_time=(2026, 12, 1, 0, 0, 0))
            z.writestr(zi, data)
    return buf.getvalue()


FAKE_LOGIN_HTML = """<!DOCTYPE html>
<html><body>
<!-- SYNTHETIC SAMPLE: harmless placeholder. The form posts to a reserved .test address that does not exist. -->
<h3>Secure document portal</h3>
<form action="https://collect.northgate-supplies.test/post" method="post">
  Email: <input type="text" name="u"><br>Password: <input type="password" name="p"><br>
  <input type="submit" value="Sign in to view invoice">
</form>
</body></html>
"""


def auth_header(spf=None, dkim=None, dmarc=None, server=GATEWAY):
    parts = [server]
    if spf:
        parts.append("spf=%s (%s) smtp.mailfrom=%s" % spf)
    if dkim:
        if dkim[0] == "none":
            parts.append("dkim=none (no signature)")
        else:
            parts.append("dkim=%s header.d=%s header.s=%s" % dkim)
    if dmarc:
        parts.append("dmarc=%s (p=%s) header.from=%s" % dmarc)
    return "; ".join(parts)


def hop(frm, ip, by, when, proto="ESMTPS"):
    return {"from": frm, "ip": ip, "by": by, "when": when, "proto": proto}


def build(spec: dict) -> bytes:
    m = EmailMessage(policy=policy.SMTP)
    m["Return-Path"] = "<%s>" % spec["return_path"]
    # Received headers: newest on top, so I add the last hop first
    for i in range(len(spec["hops"]), 0, -1):
        h = spec["hops"][i - 1]
        m["Received"] = "from %s ([%s]) by %s with %s id lab%04d; %s" % (
            h["from"], h["ip"], h["by"], h["proto"], i, format_datetime(h["when"]))
    for extra in spec.get("auth_extra", []):
        m["Authentication-Results"] = extra
    m["Authentication-Results"] = spec["auth"]
    if spec.get("received_spf"):
        m["Received-SPF"] = spec["received_spf"]
    if spec.get("dkim_sig"):
        d, s = spec["dkim_sig"]
        m["DKIM-Signature"] = ("v=1; a=rsa-sha256; c=relaxed/relaxed; d=%s; s=%s; h=from:to:subject:date; "
                               "bh=U1lOVEhFVElDLVNBTVBMRS1ISUdI; b=U1lOVEhFVElDLVNBTVBMRS1TSUc=" % (d, s))
    m["From"] = spec["from"]
    m["To"] = spec.get("to", VICTIM)
    if spec.get("reply_to"):
        m["Reply-To"] = spec["reply_to"]
    m["Subject"] = spec["subject"]
    m["Date"] = format_datetime(spec["date"])
    if spec.get("message_id"):
        m["Message-ID"] = "<%s>" % spec["message_id"]
    for k, v in spec.get("headers", {}).items():
        m[k] = v
    m["X-Synthetic-Sample"] = "true; generated for phishing-analysis-lab"
    text = spec["text"] + "\n\n" + NOTE + "\n"
    m.set_content(text)
    if spec.get("html"):
        m.add_alternative(spec["html"].replace("</body>", "<p><small>%s</small></p></body>" % NOTE), subtype="html")
    for fname, mime, data in spec.get("attachments", []):
        maintype, subtype = mime.split("/")
        m.add_attachment(data, maintype=maintype, subtype=subtype, filename=fname)
    n = 0
    for part in m.walk():
        if part.is_multipart():
            n += 1
            part.set_boundary("=_synthetic_sample_%d" % n)
    return m.as_bytes()


def t(day, hh, mm, ss=0, month=12, tz=UTC):
    return datetime(2026, month, day, hh, mm, ss, tzinfo=tz)


def specs():
    est = timezone(timedelta(hours=-5))
    S = {}

    # ---------------------------------------------------------------- phishing
    S["01_phish_credential_harvest"] = dict(
        return_path="security-noreply@micros0ft-365.test",
        from_="\"Microsoft 365 Security\" <security-noreply@micros0ft-365.test>",
        subject="Action required: your password expires in 24 hours",
        date=t(3, 14, 2, 11),
        message_id="8f1c2a@relay-12.micros0ft-365.test",
        hops=[hop("relay-12.micros0ft-365.test", "198.51.100.23", "smtp-in.hosting-a.invalid", t(3, 14, 2, 10)),
              hop("smtp-in.hosting-a.invalid", "198.51.100.40", GATEWAY, t(3, 9, 2, 14, tz=est))],
        auth=auth_header(("softfail", "domain of transitioning micros0ft-365.test does not designate 198.51.100.23 as permitted sender", "micros0ft-365.test"),
                         ("none",), ("fail", "NONE", "micros0ft-365.test")),
        text="Hello jordan.lee,\n\nYour Microsoft 365 password expires in 24 hours. To avoid losing access to your mail and files, verify your account immediately.\n\nKeep my password: http://login.micros0ft-365.test/verify?user=jordan.lee%40example.com\n\nIf you do nothing your account will be suspended.\n\nMicrosoft 365 Security Team",
        html="""<html><body><p>Hello jordan.lee,</p>
<p>Your Microsoft 365 password <b>expires in 24 hours</b>. To avoid losing access to your mail and files, verify your account immediately.</p>
<p><a href="http://login.micros0ft-365.test/verify?user=jordan.lee%40example.com">https://account.microsoft.com/password/keep</a></p>
<p><a href="http://login.micros0ft-365.test/verify?user=jordan.lee%40example.com"><b>Keep my password</b></a></p>
<p>If you do nothing your account will be suspended.</p><p>Microsoft 365 Security Team</p></body></html>""",
    )
    S["02_phish_invoice_html_attachment"] = dict(
        return_path="accounts@northgate-supplies.test",
        from_="\"Accounts Receivable\" <accounts@northgate-supplies.test>",
        reply_to="payments.team@freemail.test",
        subject="Outstanding invoice INV-20481 - payment overdue",
        date=t(4, 8, 41, 5),
        message_id="b77d01@northgate-supplies.test",
        hops=[hop("mail.northgate-supplies.test", "203.0.113.77", "smtp1.northgate-supplies.test", t(3, 23, 30, 0)),
              hop("smtp1.northgate-supplies.test", "203.0.113.77", GATEWAY, t(4, 3, 41, 9, tz=est))],
        auth=auth_header(("pass", "domain of accounts@northgate-supplies.test designates 203.0.113.77 as permitted sender", "northgate-supplies.test"),
                         ("pass", "northgate-supplies.test", "mail1"), ("pass", "NONE", "northgate-supplies.test")),
        dkim_sig=("northgate-supplies.test", "mail1"),
        text="Hi,\n\nOur records show invoice INV-20481 is overdue. Please open the attached invoice and sign in to view the payment details. This is your final notice before the account is sent to collections.\n\nPlease reply to payments.team with the remittance.\n\nAccounts Receivable",
        attachments=[("Invoice_INV-20481.pdf.html", "text/html", FAKE_LOGIN_HTML.encode())],
    )
    S["03_phish_bec_ceo_fraud"] = dict(
        return_path="dana.whitfield.ceo@freemail.test",
        from_="\"Dana Whitfield\" <dana.whitfield.ceo@freemail.test>",
        reply_to="dwhitfield.office@mailbox-relay.test",
        subject="Quick favour - are you available?",
        date=t(7, 10, 15, 30),
        message_id="c4a9e0@freemail.test",
        hops=[hop("webmail.freemail.test", "192.0.2.88", "mta.freemail.test", t(7, 15, 15, 29)),
              hop("mta.freemail.test", "192.0.2.15", GATEWAY, t(7, 10, 15, 32, tz=est))],
        auth=auth_header(("pass", "domain of dana.whitfield.ceo@freemail.test designates 192.0.2.15 as permitted sender", "freemail.test"),
                         ("pass", "freemail.test", "fm2026"), ("pass", "NONE", "freemail.test")),
        dkim_sig=("freemail.test", "fm2026"),
        text="Jordan,\n\nAre you at your desk? I'm in a meeting and can't take calls. I need you to handle a quick favour for me, urgently and keep this confidential for now.\n\nI need to process a payment to a new vendor today. I'll send the bank details once you confirm you're available. Buy 5 gift cards of $200 each if the wire transfer can't go through in time.\n\nReply only here.\n\nDana Whitfield\nCEO",
    )
    S["04_phish_lookalike_domain"] = dict(
        return_path="payroll@examp1e-hr.test",
        from_="\"HR Payroll\" <payroll@examp1e-hr.test>",
        subject="Action required: confirm your direct deposit details today",
        date=t(8, 9, 5, 0),
        message_id="e5512b@examp1e-hr.test",
        hops=[hop("mail.examp1e-hr.test", "203.0.113.120", "relay.examp1e-hr.test", t(8, 14, 4, 50)),
              hop("relay.examp1e-hr.test", "203.0.113.120", GATEWAY, t(8, 9, 5, 2, tz=est))],
        auth=auth_header(("pass", "domain of payroll@examp1e-hr.test designates 203.0.113.120 as permitted sender", "examp1e-hr.test"),
                         ("pass", "examp1e-hr.test", "s1"), ("pass", "NONE", "examp1e-hr.test")),
        dkim_sig=("examp1e-hr.test", "s1"),
        text="Hello,\n\nPayroll is moving to a new portal. Please confirm your direct deposit details today or your next paycheck may be delayed.\n\nOpen the portal: http://benefits.examp1e-hr.test/login\n\nHR Payroll, Example Corp",
        html="""<html><body><p>Hello,</p><p>Payroll is moving to a new portal. Please <b>confirm your direct deposit details today</b> or your next paycheck may be delayed.</p>
<p><a href="http://benefits.examp1e-hr.test/login">https://hr.example.com/benefits</a></p><p>HR Payroll, Example Corp</p></body></html>""",
    )
    cyr = "\u0430pple-support.test"            # first letter is Cyrillic 'a'
    cyr_ascii = cyr.encode("idna").decode("ascii")
    S["05_phish_invoice_macro_vendor_compromise"] = dict(
        return_path="billing@bluepeak-logistics.test",
        from_="\"Maya Okafor\" <billing@bluepeak-logistics.test>",
        subject="Remittance advice for December",
        date=t(9, 11, 20, 0),
        message_id="3d0f77@bluepeak-logistics.test",
        hops=[hop("mail.bluepeak-logistics.test", "192.0.2.201", "smtp.bluepeak-logistics.test", t(9, 16, 20, 0)),
              hop("smtp.bluepeak-logistics.test", "192.0.2.201", GATEWAY, t(9, 11, 20, 3, tz=est))],
        auth=auth_header(("pass", "domain of billing@bluepeak-logistics.test designates 192.0.2.201 as permitted sender", "bluepeak-logistics.test"),
                         ("pass", "bluepeak-logistics.test", "bp2026"), ("pass", "REJECT", "bluepeak-logistics.test")),
        dkim_sig=("bluepeak-logistics.test", "bp2026"),
        text="Hello,\n\nPlease see the attached remittance advice for our latest purchase order. Open the attached document and enable content to view the full payment schedule.\n\nThanks,\nMaya",
        attachments=[("Remittance_Advice_Dec.docm", "application/vnd.ms-word.document.macroEnabled.12", placeholder_docm())],
        note="A real vendor mailbox that an attacker has taken over. Authentication passes, so only the content gives it away.",
    )
    S["06_phish_idn_homoglyph"] = dict(
        return_path="noreply@" + cyr_ascii,
        from_="\"Apple ID Support\" <noreply@%s>" % cyr_ascii,
        subject="Your Apple ID has been locked - verify your account",
        date=t(10, 6, 12, 0),
        message_id="a1b2c3@" + cyr_ascii,
        hops=[hop("mail." + cyr_ascii, "198.51.100.66", GATEWAY, t(10, 6, 12, 2, tz=est))],
        auth=auth_header(("fail", "domain of %s does not designate 198.51.100.66 as permitted sender" % cyr_ascii, cyr_ascii),
                         ("none",), ("fail", "NONE", cyr_ascii)),
        text="Dear customer,\n\nWe detected unusual sign-in activity. Your Apple ID has been locked. Verify your identity immediately or your account will be disabled.\n\nhttp://%s/appleid/unlock\n\nApple Support" % cyr_ascii,
        html="""<html><body><p>Dear customer,</p><p>We detected <b>unusual sign-in activity</b>. Your Apple ID has been locked. Verify your identity immediately or your account will be disabled.</p>
<p><a href="http://%s/appleid/unlock">Unlock my Apple ID</a></p><p>Apple Support</p></body></html>""" % cyr_ascii,
    )
    S["07_phish_parcel_ip_shortener"] = dict(
        return_path="bounce@mailer-77.invalid",
        from_="\"DHL Express\" <tracking@dhl-parcel-notify.test>",
        subject="Parcel on hold - confirm delivery address",
        date=t(11, 21, 40, 0),
        message_id="99aa@mailer-77.invalid",
        hops=[hop("bulk-3.mailer-77.invalid", "192.0.2.150", "edge.mailer-77.invalid", t(11, 21, 40, 0)),
              hop("edge.mailer-77.invalid", "192.0.2.150", "relay2.mailer-77.invalid", t(11, 20, 55, 0)),
              hop("relay2.mailer-77.invalid", "192.0.2.151", GATEWAY, t(11, 16, 41, 3, tz=est))],
        auth=auth_header(("fail", "domain of bounce@mailer-77.invalid does not designate 192.0.2.151 as permitted sender", "mailer-77.invalid"),
                         ("none",), ("fail", "NONE", "dhl-parcel-notify.test")),
        auth_extra=["mx.mailer-77.invalid; dmarc=pass header.from=dhl-parcel-notify.test"],
        text="Your parcel is on hold because the address is incomplete. Confirm your delivery address within 24 hours or it will be returned.\n\nTrack your parcel: http://203.0.113.45/track?id=88231\nAlternate link: http://shrt.test/Xa91\nSupport: http://express-track.test@203.0.113.45/help",
        html="""<html><body><p>Your parcel is on hold because the address is incomplete. Confirm your delivery address <b>within 24 hours</b> or it will be returned.</p>
<p><a href="http://203.0.113.45/track?id=88231">Track your parcel</a></p><p><a href="http://shrt.test/Xa91">Confirm address</a></p>
<p><a href="http://express-track.test@203.0.113.45/help">Support</a></p><img src="http://203.0.113.45/p.gif" width="1" height="1"></body></html>""",
    )
    # ---------------------------------------------------------------- legitimate
    S["08_legit_internal_meeting"] = dict(
        return_path="alex.morgan@example.com",
        from_="\"Alex Morgan\" <alex.morgan@example.com>",
        subject="Planning meeting moved to Thursday 2pm",
        date=t(9, 15, 3, 0),
        message_id="2c91d0@mail.example.com",
        hops=[hop("laptop-alex.example.com", "10.20.4.18", "mail.example.com", t(9, 15, 3, 0, tz=est)),
              hop("mail.example.com", "10.20.1.5", GATEWAY, t(9, 15, 3, 1, tz=est))],
        auth=auth_header(("pass", "domain of alex.morgan@example.com designates 10.20.1.5 as permitted sender", "example.com"),
                         ("pass", "example.com", "corp2026"), ("pass", "REJECT", "example.com")),
        dkim_sig=("example.com", "corp2026"),
        text="Hi Jordan,\n\nThe planning meeting moved to Thursday at 2pm. Agenda and notes are here: https://calendar.example.com/event/2231\n\nCould you confirm by end of day so I can book the room?\n\nThanks,\nAlex",
    )
    S["09_legit_newsletter_esp"] = dict(
        return_path="bounce-4411@mailer.esp-mail.test",
        from_="\"ShopBright\" <news@shopbright.test>",
        subject="Winter sale starts Friday: 20% off for subscribers",
        date=t(10, 13, 0, 0),
        message_id="4411.2026@mailer.esp-mail.test",
        hops=[hop("mta12.esp-mail.test", "203.0.113.9", "mx-in.esp-mail.test", t(10, 18, 0, 0)),
              hop("mx-in.esp-mail.test", "203.0.113.10", GATEWAY, t(10, 13, 0, 4, tz=est))],
        auth=auth_header(("pass", "domain of bounce-4411@mailer.esp-mail.test designates 203.0.113.10 as permitted sender", "mailer.esp-mail.test"),
                         ("pass", "shopbright.test", "s2026"), ("pass", "QUARANTINE", "shopbright.test")),
        dkim_sig=("shopbright.test", "s2026"),
        headers={"List-Unsubscribe": "<https://mailer.esp-mail.test/u/4411>, <mailto:unsubscribe@shopbright.test>"},
        text="Hello,\n\nOur winter sale starts Friday and ends Sunday. Subscribers get 20% off.\n\nBrowse the sale: https://shopbright.test/winter\nUnsubscribe: https://mailer.esp-mail.test/u/4411\n\nShopBright",
        html="""<html><body><p>Hello,</p><p>Our winter sale starts Friday and ends Sunday. Subscribers get 20% off.</p>
<p><a href="https://click.esp-mail.test/r/4411?to=winter">Browse the sale</a></p>
<p><a href="https://mailer.esp-mail.test/u/4411">Unsubscribe</a></p></body></html>""",
    )
    S["10_legit_receipt_pdf"] = dict(
        return_path="receipts@cloudnotes.test",
        from_="\"CloudNotes Billing\" <receipts@cloudnotes.test>",
        subject="Your CloudNotes receipt for December",
        date=t(1, 7, 30, 0),
        message_id="r-20261201-77@cloudnotes.test",
        hops=[hop("out3.cloudnotes.test", "192.0.2.60", GATEWAY, t(1, 2, 30, 2, tz=est))],
        auth=auth_header(("pass", "domain of receipts@cloudnotes.test designates 192.0.2.60 as permitted sender", "cloudnotes.test"),
                         ("pass", "cloudnotes.test", "bill2026"), ("pass", "REJECT", "cloudnotes.test")),
        dkim_sig=("cloudnotes.test", "bill2026"),
        text="Thanks for your payment. Your receipt for December is attached. You can also see it at https://cloudnotes.test/account/receipts/77\n\nCloudNotes",
        attachments=[("Receipt_2026-12.pdf", "application/pdf", tiny_pdf("SYNTHETIC SAMPLE RECEIPT"))],
    )
    # ---------------------------------------------------------------- borderline
    S["11_borderline_promo_shortener"] = dict(
        return_path="promo@deals-mail.test",
        from_="\"Deals Weekly\" <promo@deals-mail.test>",
        subject="Your reward expires today!!",
        date=t(12, 12, 2, 0),
        message_id="p8821@deals-mail.test",
        hops=[hop("bulk.deals-mail.test", "203.0.113.200", GATEWAY, t(12, 12, 2, 5, tz=est))],
        auth=auth_header(("softfail", "domain of transitioning promo@deals-mail.test does not designate 203.0.113.200 as permitted sender", "deals-mail.test"),
                         ("none",), ("none", "NONE", "deals-mail.test")),
        text="You've been selected! Claim your reward now, it expires today.\n\nhttp://shrt.test/R7q2\n\nDeals Weekly",
        html="""<html><body><p>You've been selected! <b>Claim your reward now</b>, it expires today.</p>
<p><a href="http://shrt.test/R7q2">Claim reward</a></p></body></html>""",
    )
    return S


def write_samples(out_dir) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = {}
    truth = {"01": "phishing", "02": "phishing", "03": "phishing", "04": "phishing", "05": "phishing",
             "06": "phishing", "07": "phishing", "08": "legit", "09": "legit", "10": "legit", "11": "benign-marketing"}
    expected = {"01": "phishing", "02": "phishing", "03": "phishing", "04": "phishing", "05": "suspicious",
                "06": "phishing", "07": "phishing", "08": "likely legit", "09": "likely legit",
                "10": "likely legit", "11": "suspicious"}
    scenario = {"01": "Credential harvest (fake Microsoft 365 password expiry)",
                "02": "Invoice lure with an HTML attachment that is a fake login page",
                "03": "CEO fraud / BEC from a free mail account",
                "04": "Lookalike domain of my own organisation (examp1e-hr.test) with passing authentication",
                "05": "Macro document from a taken-over vendor mailbox, authentication passes",
                "06": "IDN homoglyph domain (Cyrillic a) pretending to be Apple ID",
                "07": "Parcel notice with raw-IP link, shortener, user@host trick and a forged Authentication-Results header",
                "08": "Normal internal meeting mail",
                "09": "Newsletter sent through a mailing service (third-party Return-Path, aligned DKIM)",
                "10": "Receipt with a PDF attachment",
                "11": "Pushy marketing mail: not an attack, but worth a human look"}
    for name, spec in specs().items():
        spec = dict(spec)
        spec["from"] = spec.pop("from_")
        note = spec.pop("note", "")
        data = build(spec)
        (out_dir / (name + ".eml")).write_bytes(data)
        key = name[:2]
        manifest[name + ".eml"] = {"scenario": scenario[key], "ground_truth": truth[key],
                                   "expected_verdict": expected[key], "note": note}
    manifest["12_dkim_signed_ok.eml"] = {"scenario": "Internal payment confirmation, self-signed with DKIM (key generated for the demo)",
                                         "ground_truth": "legit", "expected_verdict": "likely legit", "note": "Lives in samples/dkim/"}
    manifest["13_dkim_body_tampered.eml"] = {"scenario": "Same message with the bank details changed AFTER signing: DKIM must fail",
                                             "ground_truth": "phishing", "expected_verdict": "suspicious", "note": "Lives in samples/dkim/"}
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest
