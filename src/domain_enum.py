"""Domain enumeration: find subdomains and assess takeover risk."""

import ipaddress
import re
import sys
from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.resolver

from http_client import get_json

# Certificate Transparency logs. Every publicly trusted SSL certificate
# issued is published here, so querying for a domain reveals subdomains
# that have ever had a certificate - entirely passive, we never contact
# the target itself.
CRT_SH_URL = "https://crt.sh/"

# Cap how many subdomains we resolve and inspect, so a large domain
# doesn't make the tool appear to hang.
MAX_SUBDOMAINS = 25

# Subdomains are checked in parallel: each check is mostly waiting on the
# network, so threads give a large speed-up without extra dependencies.
WORKERS = 10

# Seconds allowed for one DNS lookup, including retries across nameservers.
DNS_TIMEOUT = 5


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


def make_resolver():
    """Return a DNS resolver using the system's nameservers.

    Falls back to public resolvers if the system has no usable resolver
    configuration (e.g. a minimal container without /etc/resolv.conf).
    """
    try:
        resolver = dns.resolver.Resolver()
    except dns.resolver.NoResolverConfiguration:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    resolver.lifetime = DNS_TIMEOUT
    return resolver


RESOLVER = make_resolver()


def resolve_host(name):
    """Look up `name` in DNS and return a dict describing what was found.

    Keys:
      cname    - the CNAME target if the name is an alias, else None
      ips      - list of IP addresses (IPv4, or IPv6 if there is no IPv4)
      error    - short reason if the name could not be resolved, else None
      dangling - True when the name is a CNAME whose target does not exist
                 (the classic subdomain takeover precondition)
    """
    result = {"cname": None, "ips": [], "error": None, "dangling": False}

    # Step 1: is this name an alias? Asked separately so we know the
    # CNAME target even when that target no longer resolves.
    try:
        answer = RESOLVER.resolve(name, "CNAME")
        result["cname"] = answer[0].target.to_text().rstrip(".").lower()
    except dns.resolver.NXDOMAIN:
        result["error"] = "does not exist (NXDOMAIN)"
        return result
    except dns.resolver.NoAnswer:
        pass  # Not an alias - normal for most names.
    except dns.exception.DNSException as error:
        result["error"] = f"DNS lookup failed ({type(error).__name__})"
        return result

    # Step 2: the addresses. The resolver follows any CNAME chain for us.
    for record_type in ("A", "AAAA"):
        try:
            answer = RESOLVER.resolve(name, record_type)
            result["ips"] = sorted(record.address for record in answer)
            break
        except dns.resolver.NXDOMAIN:
            # The name exists (it has a CNAME) but the alias target doesn't.
            if result["cname"]:
                result["dangling"] = True
                result["error"] = "CNAME target does not exist (NXDOMAIN)"
            else:
                result["error"] = "does not exist (NXDOMAIN)"
            return result
        except dns.resolver.NoAnswer:
            continue  # No record of this type - try the next one.
        except dns.exception.DNSException as error:
            result["error"] = f"DNS lookup failed ({type(error).__name__})"
            return result

    if not result["ips"] and not result["error"]:
        result["error"] = "no A/AAAA records"
    return result


def analyse_subdomain(name):
    """Gather everything we report about one subdomain into a dict."""
    info = {"name": name}
    info.update(resolve_host(name))
    return info


def format_subdomain(info):
    """Return the report lines for one analysed subdomain."""
    if info["ips"]:
        address = ", ".join(info["ips"])
    else:
        address = f"not resolved - {info['error']}"
    lines = [f"  - {info['name']} (IP: {address})"]
    if info["cname"]:
        lines.append(f"    CNAME: {info['cname']}")
    return lines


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

    selected = sorted(subdomains)[:MAX_SUBDOMAINS]
    # Progress goes to stderr so it is visible but not saved in the report.
    print(f"Checking {len(selected)} subdomains...", file=sys.stderr)

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        # pool.map keeps results in the same (sorted) order as the input.
        results = list(pool.map(analyse_subdomain, selected))

    for info in results:
        lines.extend(format_subdomain(info))

    if len(subdomains) > MAX_SUBDOMAINS:
        lines.append(f"  ... and {len(subdomains) - MAX_SUBDOMAINS} more")

    return lines