"""Lookalike / homoglyph domain detection.

Idea: reduce a name to a 'skeleton' where look-alike characters collapse to the same letter
(Cyrillic а -> a, 0 -> o, 1/l/i -> l, rn -> m ...). If a domain's skeleton equals a brand's
skeleton but the domain is not the real brand domain, it is a lookalike.
"""
import re
import unicodedata
from dataclasses import dataclass

from .config import LOOKALIKE_TARGETS
from .util import registered_domain, registered_label, to_unicode_host

CONFUSABLES = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ԛ": "q", "ԝ": "w", "ь": "b", "п": "n",
    # Greek and Latin look-alikes
    "ο": "o", "α": "a", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "τ": "t", "ɡ": "g", "ı": "i",
    "ℓ": "l", "ǀ": "l",
}
DIGITS = {"0": "o", "1": "l", "3": "e", "5": "s"}


def skeleton(text: str) -> str:
    s = unicodedata.normalize("NFKC", text.lower())
    s = "".join(CONFUSABLES.get(ch, ch) for ch in s)
    s = s.replace("-", "").replace("rn", "m").replace("vv", "w")
    s = "".join(DIGITS.get(ch, ch) for ch in s)
    return s.replace("i", "l").replace("|", "l")


def damerau(a: str, b: str) -> int:
    """Edit distance that also counts swapping two neighbouring letters as one edit."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def scripts_in(text: str) -> set:
    out = set()
    for ch in text:
        if ch.isalpha():
            try:
                out.add(unicodedata.name(ch).split()[0])
            except ValueError:
                out.add("UNKNOWN")
    return out


@dataclass
class LookalikeHit:
    domain: str          # what appeared in the email
    target: str          # the real domain it imitates
    technique: str       # how it imitates it
    detail: str


def check_domain(host: str, targets=None):
    """Return a list of LookalikeHit for one hostname (empty list = nothing suspicious)."""
    targets = targets or LOOKALIKE_TARGETS
    shown = to_unicode_host(host)
    if not shown or re.match(r"^[\d.:]+$", shown):
        return []
    reg = registered_domain(shown)
    label = registered_label(shown)
    hits = []
    for target in targets:
        if reg == target:
            continue                                     # the genuine domain
        t_label = registered_label(target)
        t_skel = skeleton(t_label)
        flat = label.replace("-", "")
        non_ascii = any(ord(c) > 127 for c in label)
        technique = detail = None
        # 1. the real domain used as a subdomain: paypal.com.evil.test
        if ("." + shown + ".").find("." + target + ".") != -1 and reg != target:
            technique = "brand domain used as a subdomain"
            detail = "the real domain %s appears in the host name but the registered domain is %s" % (target, reg)
        # 2. same skeleton, different spelling
        elif label != t_label and skeleton(label) == t_skel:
            if non_ascii:
                technique = "IDN homoglyph"
                detail = "uses look-alike characters (%s) to imitate %s" % (
                    ", ".join(sorted(scripts_in(label))), t_label)
            elif flat == t_label:
                technique = "hyphen insertion"
                detail = "'%s' is '%s' with hyphens added" % (label, t_label)
            else:
                technique = "character substitution"
                detail = "'%s' swaps look-alike characters for '%s'" % (label, t_label)
        # 3. a typo of the brand name
        elif len(t_label) >= 5 and len(flat) >= 5 and 0 < damerau(flat, t_label) <= (1 if len(t_label) < 8 else 2) \
                and skeleton(label) != t_skel:
            technique = "typosquat"
            detail = "'%s' is one or two typing mistakes away from '%s'" % (label, t_label)
        else:
            # 4. brand name inside a longer hyphenated name: paypal-secure, examp1e-hr
            for tok in label.split("-"):
                if tok == t_label and len(t_label) >= 3 and label != t_label:
                    technique = "brand keyword in domain"
                    detail = "'%s' contains the brand name '%s' but belongs to %s" % (label, t_label, reg)
                    break
                if tok != t_label and len(tok) >= 4 and skeleton(tok) == t_skel:
                    technique = ("IDN homoglyph (inside a longer name)" if any(ord(c) > 127 for c in tok)
                                 else "character substitution (inside a longer name)")
                    detail = "'%s' inside '%s' imitates '%s'" % (tok, label, t_label)
                    break
        if technique:
            hits.append(LookalikeHit(domain=host, target=target, technique=technique, detail=detail))
    return hits
