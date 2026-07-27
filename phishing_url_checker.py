"""
phishing_url_checker.py

A small heuristic tool that scores a URL for common phishing / typosquatting
red flags. This is a defensive analysis tool: it does not send any network
requests and does not interact with any live website. It is intended as a
teaching artefact for the COMP6441 project "How Teens Get Hacked Online".

Heuristics used (each adds points to a 0-100 risk score):
  1. Edit-distance ("typosquat") closeness to a small set of well-known
     platform domains, without being an exact match.
  2. Brand name appearing as a subdomain rather than the actual registered
     domain (e.g. "instagram.verify-secure.net").
  3. Use of an IP address instead of a domain name.
  4. Suspicious / low-reputation top-level domains commonly abused in
     scam campaigns (.gift, .top, .xyz, .click, .support, .zip).
  5. Missing HTTPS.
  6. Excessive subdomain depth (a common obfuscation trick).

This is intentionally a static, offline string-analysis tool - it cannot be
used to build or host a phishing page, only to flag suspicious-looking links.
"""

from dataclasses import dataclass
from urllib.parse import urlparse
import re

# A small reference list of legitimate platform domains a teen guide might
# reasonably want to protect against impersonation of.
KNOWN_DOMAINS = [
    "instagram.com", "snapchat.com", "discord.com", "tiktok.com",
    "roblox.com", "youtube.com", "spotify.com",
]

SUSPICIOUS_TLDS = {".gift", ".top", ".xyz", ".click", ".support", ".zip", ".loan"}


def levenshtein(a: str, b: str) -> int:
    """Standard edit-distance implementation (no external deps)."""
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cur[j] = min(
                prev[j] + 1,       # deletion
                cur[j - 1] + 1,    # insertion
                prev[j - 1] + (ca != cb),  # substitution
            )
        prev = cur
    return prev[-1]


@dataclass
class ScanResult:
    url: str
    score: int
    reasons: list


def scan_url(url: str) -> ScanResult:
    reasons = []
    score = 0
    parsed = urlparse(url if "//" in url else "//" + url)
    host = (parsed.hostname or "").lower()
    scheme = parsed.scheme

    # 1. Typosquat distance to known domains
    labels = host.split(".")
    root_domain = ".".join(labels[-2:]) if len(labels) >= 2 else host
    for known in KNOWN_DOMAINS:
        dist = levenshtein(root_domain, known)
        if 0 < dist <= 2:
            score += 35
            reasons.append(f"'{root_domain}' is only {dist} character(s) from "
                            f"the real domain '{known}' (likely typosquat)")
            break

    # 2. Brand name embedded as a subdomain, not the real domain
    if len(labels) > 2:
        subdomain_part = ".".join(labels[:-2])
        for known in KNOWN_DOMAINS:
            brand = known.split(".")[0]
            if brand in subdomain_part and root_domain != known:
                score += 30
                reasons.append(f"Brand name '{brand}' appears as a subdomain, "
                                f"but the real domain is actually '{root_domain}'")
                break

    # 3. IP address instead of a domain
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        score += 25
        reasons.append("Uses a raw IP address instead of a domain name")

    # 4. Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            score += 15
            reasons.append(f"Uses a low-reputation TLD commonly seen in scams ({tld})")
            break

    # 5. Missing HTTPS
    if scheme and scheme != "https":
        score += 10
        reasons.append("Does not use HTTPS")

    # 6. Excessive subdomain depth
    if len(labels) > 4:
        score += 10
        reasons.append("Unusually deep subdomain chain (common obfuscation trick)")

    score = min(score, 100)
    return ScanResult(url=url, score=score, reasons=reasons)


def risk_label(score: int) -> str:
    if score >= 60:
        return "HIGH RISK"
    if score >= 30:
        return "SUSPICIOUS"
    return "LOW RISK"


TEST_URLS = [
    "https://www.instagram.com/accounts/login/",
    "http://instagrarn.com/login",
    "https://instagram.verify-secure-login.net/",
    "http://192.168.4.21/insta-login",
    "https://discord-nitro-free.gift/claim",
    "https://www.discord.com/download",
    "https://accounts.snapchat.com.recovery.support/verify",
    "https://open.spotify.com/premium",
]

if __name__ == "__main__":
    print(f"{'URL':55} {'Score':>6}  Verdict")
    print("-" * 90)
    for url in TEST_URLS:
        result = scan_url(url)
        print(f"{url:55} {result.score:>5}%  {risk_label(result.score)}")
        for r in result.reasons:
            print(f"    - {r}")
    print()
