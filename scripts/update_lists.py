#!/usr/bin/env python3
"""Add current malicious IPs and domains to Project Greer's lists.

Downloads the feeds named in SOURCES.md, drops anything that looks like a
legitimate service, and adds what is left. Existing entries are only ever
removed when they appear in allowlist.txt.

If a feed is missing, unusually small, or would add an unusually large number
of entries, the script stops before writing anything.

Needs Python 3.9+ and nothing else. Run it from anywhere:

    python3 scripts/update_lists.py            # update the lists
    python3 scripts/update_lists.py --dry-run  # only report what would change
"""
import argparse
import bisect
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IP_FILE = ROOT / "ip-adresses.txt"
DOMAIN_FILE = ROOT / "domains.txt"
ALLOW_FILE = ROOT / "allowlist.txt"

RAW = "https://raw.githubusercontent.com"
IPSUM = f"{RAW}/stamparm/ipsum/master/ipsum.txt"
PHISHING = f"{RAW}/Phishing-Database/Phishing.Database/master"
SCAM = f"{RAW}/durablenapkin/scamblocklist/master/hosts.txt"
MISP = f"{RAW}/MISP/misp-warninglists/main/lists"
SUFFIXES = f"{RAW}/publicsuffix/list/main/public_suffix_list.dat"

# An IP must be on at least this many of IPsum's blacklists.
MIN_BLACKLISTS = 3

# Smallest believable size for each feed. A smaller one is treated as broken.
MIN_IPSUM, MIN_PHISHING_IPS = 5_000, 1_000
MIN_PHISHING_DOMAINS, MIN_SCAM = 100_000, 500
MIN_SUFFIXES = 5_000

# Most entries a single run may add. Raise these only after checking the feeds.
MAX_NEW_IPS, MAX_NEW_DOMAINS = 50_000, 150_000

# GitHub rejects files over 100 MB.
MAX_FILE_BYTES = 95_000_000

# MISP warning lists: address ranges and names that belong to legitimate services.
SAFE_RANGES = """
    akamai apple-ipv4 bunny-net cachefly cdn77 cloudflare crl-ip fastly github google
    google-gmail-sending-ips googlebot icloud-private-relay imperva microsoft-office365-ip
    multicast openai-gptbot public-dns-v4 rfc1918 rfc5735 rfc6598 salesforce shadowserver
    sinkholes smtp-receiving-ips smtp-sending-ips sucuri telegram-ips
    umbrella-blockpage-v4 wikimedia zscaler
""".split()
SAFE_DOMAINS = """
    apple-domains bank-website captive-portals cisco_top10k cloudflare-top100k
    common-ioc-false-positive dynamic-dns google link-in-bio microsoft microsoft-office365
    moz-top500 public-dns-hostname ti-falsepositives tranco tranco10k university_domains
    url-shortener
""".split()
RESTRICTED_TLDS = (".gov", ".edu", ".mil")

DOMAIN = re.compile(
    r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}"
)


class UpdateError(Exception):
    """The update cannot be done safely."""


def fetch(url):
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=90) as response:
                return response.read().decode("utf-8")
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            permanent = isinstance(error, urllib.error.HTTPError) and error.code in (403, 404, 410)
            if permanent or attempt == 3:
                raise UpdateError(f"could not download {url}: {error}") from error
            time.sleep(2 ** (attempt + 1))


def entries(text):
    """Return the lines that are neither blank nor comments, stripped."""
    lines = (line.strip() for line in text.splitlines())
    return [line for line in lines if line and not line.startswith("#")]


def need(name, items, minimum):
    if len(items) < minimum:
        raise UpdateError(f"{name} has {len(items):,} entries, expected at least {minimum:,}")
    return items


def fetch_parts(folder):
    """Download a Phishing.Database list, which is split across several files."""
    names = dict.fromkeys(entries(fetch(f"{PHISHING}/{folder}/{folder}.manifest.txt")))
    result = []
    for name in names:
        if not re.fullmatch(re.escape(folder) + r"\d+\.txt", name):
            raise UpdateError(f"unexpected file name in the {folder} manifest: {name!r}")
        result += entries(fetch(f"{PHISHING}/{folder}/{name}"))
    return result


def fetch_misp(name):
    return need(f"MISP {name}", json.loads(fetch(f"{MISP}/{name}/list.json"))["list"], 1)


class Ranges:
    """Fast lookup of whether an IPv4 address is inside any of many networks."""

    def __init__(self, networks):
        merged = ipaddress.collapse_addresses(networks)
        self.spans = [(int(n.network_address), int(n.broadcast_address)) for n in merged]
        self.starts = [start for start, _ in self.spans]

    def __contains__(self, address):
        index = bisect.bisect_right(self.starts, int(address)) - 1
        return index >= 0 and int(address) <= self.spans[index][1]


def to_network(text):
    try:
        network = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None
    return network if network.version == 4 else None


def new_ips(existing, allowed):
    found = []
    for line in entries(fetch(IPSUM)):
        address, count = line.split()
        if int(count) >= MIN_BLACKLISTS:
            found.append(address)
    need("IPsum", found, MIN_IPSUM)
    found += need("Phishing.Database IPs", fetch_parts("phishing-IPs-ACTIVE"), MIN_PHISHING_IPS)

    listed = Ranges(filter(None, map(to_network, existing)))
    safe = Ranges([n for name in SAFE_RANGES for n in map(to_network, fetch_misp(name)) if n])
    result = set()
    for text in found:
        try:
            address = ipaddress.IPv4Address(text)
        except ValueError:
            continue
        if not address.is_global or address.is_multicast or str(address) in allowed:
            continue
        if address not in listed and address not in safe:
            result.add(str(address))
    return result


def public_suffixes():
    result = set()
    for line in fetch(SUFFIXES).splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        rule = line.lstrip("!")
        rule = rule[2:] if rule.startswith("*.") else rule
        try:
            result.add(rule if rule.isascii() else rule.encode("idna").decode())
        except UnicodeError:
            continue
    return need("Public Suffix List", result, MIN_SUFFIXES)


def new_domains(existing, allowed):
    found = need("Phishing.Database domains", fetch_parts("phishing-domains-ACTIVE"),
                 MIN_PHISHING_DOMAINS)
    # The scam list is a hosts file, so the domain is the last word on each line.
    found += need("Scam blocklist", [x.split()[-1] for x in entries(fetch(SCAM))], MIN_SCAM)

    suffixes = public_suffixes()
    safe = {x.strip().lower().lstrip(".") for name in SAFE_DOMAINS for x in fetch_misp(name)}
    result = set()
    for text in found:
        domain = text.lower().rstrip(".")
        bare = domain[4:] if domain.startswith("www.") else domain
        if not DOMAIN.fullmatch(domain) or domain.rsplit(".", 1)[-1] not in suffixes:
            continue
        if domain in existing or domain in allowed or domain.endswith(RESTRICTED_TLDS):
            continue
        if bare in suffixes or bare in safe or domain in safe:
            continue
        result.add(domain)
    return result


def split_allowed(text, allowed):
    """Return the file's lines without allowlisted entries, and what was removed."""
    lines = text.splitlines()
    kept = [line for line in lines if line.strip().lower() not in allowed]
    removed = [line.strip() for line in lines if line.strip().lower() in allowed]
    return kept, removed


def write(path, lines):
    data = ("\n".join(lines) + "\n").encode("utf-8")
    if len(data) > MAX_FILE_BYTES:
        raise UpdateError(f"{path.name} would be {len(data):,} bytes, too large for GitHub")
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(data)
    return temporary


def main():
    parser = argparse.ArgumentParser(description="Update Project Greer's IP and domain lists.")
    parser.add_argument("--dry-run", action="store_true", help="report changes without saving")
    options = parser.parse_args()

    allowed = {x.lower() for x in entries(ALLOW_FILE.read_text("utf-8"))}
    ip_lines, removed_ips = split_allowed(IP_FILE.read_text("utf-8"), allowed)
    domain_lines, removed_domains = split_allowed(DOMAIN_FILE.read_text("utf-8"), allowed)

    ips = new_ips(entries("\n".join(ip_lines)), allowed)
    domains = new_domains({x.strip() for x in domain_lines}, allowed)
    for name, added, most in (("IPs", ips, MAX_NEW_IPS), ("domains", domains, MAX_NEW_DOMAINS)):
        if len(added) > most:
            raise UpdateError(f"{len(added):,} new {name} is over the limit of {most:,}")

    # IPs stay in numeric order below the header. New domains go at the end.
    header = [x for x in ip_lines if not x.strip() or x.startswith("#")]
    body = [x for x in ip_lines if x.strip() and not x.startswith("#")]
    body = sorted(body + sorted(ips), key=lambda x: int(to_network(x).network_address))
    domain_lines += [f"  {x}" for x in sorted(domains)]

    summary = [
        f"IPs: {len(ips):,} added, {len(removed_ips):,} removed, {len(body):,} total",
        f"Domains: {len(domains):,} added, {len(removed_domains):,} removed, "
        f"{len(domain_lines):,} total",
    ]
    print("\n".join(summary))
    if removed_ips or removed_domains:
        print("Removed (allowlist):", ", ".join(removed_ips + removed_domains))
    if options.dry_run:
        return

    temporary = [write(IP_FILE, header + body), write(DOMAIN_FILE, domain_lines)]
    for path, target in zip(temporary, (IP_FILE, DOMAIN_FILE)):
        os.replace(path, target)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
            file.write("\n".join(f"- {line}" for line in summary) + "\n")


if __name__ == "__main__":
    try:
        main()
    except UpdateError as problem:
        sys.exit(f"Nothing was changed: {problem}")
