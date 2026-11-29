"""Domain enumeration: find subdomains and assess takeover risk."""

import re

from http_client import get_json

# Certificate Transparency logs. Every publicly trusted SSL certificate
# issued is published here, so querying for a domain reveals subdomains
# that have ever had a certificate - entirely passive, we never contact
# the target itself.
CRT_SH_URL = "https://crt.sh/"

# Cap how many subdomains we later resolve over DNS, so a large domain
# doesn't make the tool appear to hang.
MAX_SUBDOMAINS = 25


def is_valid_domain(value):
    """Return True if `value` looks like a domain name."""
    pattern = r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$"
    return bool(re.match(pattern, value))


def fetch_subdomains(domain):
    """Return (set of subdomain names, error reason or None).

    crt.sh returns one JSON record per certificate. One certificate can
    cover several names, newline-separated in name_value, and the same
    name recurs across many certificates - hence collecting into a set.
    """
    data, reason = get_json(CRT_SH_URL, params={"q": f"%.{domain}", "output": "json"})

    if data is None:
        return set(), reason

    found = set()
    for entry in data:
        for name in entry.get("name_value", "").split("\n"):
            name = name.strip().lower()
            # Wildcard certificates appear as *.example.com
            name = name.lstrip("*.")
            if name.endswith(domain):
                found.add(name)

    return found, None


def enumerate_domain(target):
    """Return a list of report lines describing `target` and its subdomains."""
    lines = ["=== Domain Enumeration ===", f"Main domain: {target}", ""]

    if not is_valid_domain(target):
        lines.append("Error: not a valid domain name.")
        return lines

    subdomains, reason = fetch_subdomains(target)

    if reason:
        lines.append(f"Error: could not query crt.sh ({reason}).")
        return lines

    lines.append(f"Subdomains found: {len(subdomains)}")
    lines.append("")

    for name in sorted(subdomains)[:MAX_SUBDOMAINS]:
        lines.append(f"  - {name}")

    if len(subdomains) > MAX_SUBDOMAINS:
        lines.append(f"  ... and {len(subdomains) - MAX_SUBDOMAINS} more")

    return lines