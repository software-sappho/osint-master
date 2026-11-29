"""Domain enumeration: find subdomains and assess takeover risk."""

import ipaddress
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


# One DNS label: letters, digits, hyphens (not at either end). Underscores
# are allowed because real records such as _dmarc.example.com use them.
LABEL_PATTERN = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def normalise_domain(value):
    """Lower-case `value` and drop a trailing dot ("Example.COM." -> "example.com")."""
    return value.strip().lower().rstrip(".")


def is_valid_domain(value):
    """Return True if `value` looks like a domain name rather than an IP or junk."""
    # "8.8.8.8" is made of valid labels, so rule out IP addresses explicitly.
    try:
        ipaddress.ip_address(value)
        return False
    except ValueError:
        pass
    labels = value.split(".")
    return len(labels) >= 2 and all(LABEL_PATTERN.match(label) for label in labels)


def clean_name(raw, domain):
    """Turn one crt.sh name into a subdomain of `domain`, or None if it isn't one.

    crt.sh name_value fields are not always hostnames: they can hold e-mail
    addresses (user@example.com), free-text CA names, or lookalikes such as
    m.testexample.com, which a bare endswith("example.com") would accept.
    """
    name = normalise_domain(raw)
    # Wildcard certificates appear as *.example.com - keep the base name.
    if name.startswith("*."):
        name = name[2:]
    # Require a dot boundary so testexample.com is not a subdomain of example.com.
    if not name.endswith("." + domain):
        return None
    # Rejects anything with spaces, "@" or other characters a hostname can't have.
    if not all(LABEL_PATTERN.match(label) for label in name.split(".")):
        return None
    return name


def fetch_subdomains(domain):
    """Return (set of subdomain names, error reason or None).

    crt.sh returns one JSON record per certificate. One certificate can
    cover several names, newline-separated in name_value, and the same
    name recurs across many certificates - hence collecting into a set.
    """
    data, reason = get_json(CRT_SH_URL, params={"q": f"%.{domain}", "output": "json"})

    if data is None:
        return set(), reason

    # crt.sh normally returns a list; anything else means an unexpected reply.
    if not isinstance(data, list):
        return set(), "unexpected reply format from crt.sh"

    found = set()
    for entry in data:
        for raw in entry.get("name_value", "").split("\n"):
            name = clean_name(raw, domain)
            if name:
                found.add(name)

    return found, None


def enumerate_domain(target):
    """Return a list of report lines describing `target` and its subdomains."""
    target = normalise_domain(target)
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