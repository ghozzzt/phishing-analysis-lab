import pytest

from phishlab.lookalike import check_domain, damerau, skeleton


@pytest.mark.parametrize("domain,target", [
    ("micros0ft-365.test", "microsoft.com"),
    ("paypa1.test", "paypal.com"),
    ("rnicrosoft.test", "microsoft.com"),
    ("examp1e-hr.test", "example.com"),
    ("paypal-secure.test", "paypal.com"),
    ("goggle.test", "google.com"),
    ("paypal.com.account-check.test", "paypal.com"),
    ("pay-pal.test", "paypal.com"),
    ("dhl-parcel-notify.test", "dhl.com"),
])
def test_lookalikes_are_caught(domain, target):
    assert target in [h.target for h in check_domain(domain)], domain


def test_cyrillic_a_is_an_idn_homoglyph():
    hits = check_domain("\u0430pple.test")
    assert hits and hits[0].target == "apple.com" and "IDN" in hits[0].technique


def test_punycode_form_is_decoded_first():
    ascii_form = "\u0430pple-support.test".encode("idna").decode()
    assert ascii_form.startswith("xn--")
    assert any(h.target == "apple.com" for h in check_domain(ascii_form))


@pytest.mark.parametrize("domain", [
    "microsoft.com", "login.microsoft.com", "example.com", "mail.example.com", "calendar.example.com",
    "shopbright.test", "esp-mail.test", "cloudnotes.test", "bluepeak-logistics.test",
    "northgate-supplies.test", "203.0.113.45", "example.org", "freemail.test",
])
def test_genuine_or_unrelated_domains_are_not_flagged(domain):
    assert check_domain(domain) == [], domain


def test_skeleton_and_distance():
    assert skeleton("paypa1") == skeleton("paypal")
    assert skeleton("rnicrosoft") == skeleton("microsoft")
    assert damerau("google", "goggle") == 1
    assert damerau("google", "googel") == 1       # swapped letters count once
