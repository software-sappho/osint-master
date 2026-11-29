"""Domain enumeration: find subdomains and assess takeover risk."""

import ipaddress
import re
import socket
import ssl
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import dns.exception
import dns.resolver

from http_client import fetch, get_json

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

# Seconds allowed to connect and complete a TLS handshake on port 443.
# Note: unlike crt.sh and DNS, this step does contact the target host.
SSL_TIMEOUT = 5

# Certificates expiring within this many days are flagged in the report.
EXPIRY_WARNING_DAYS = 30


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


# Hosting services where a subdomain takeover is possible: if a CNAME points
# at one of these and the resource behind it was deleted, anyone can sign up
# and claim that resource name, then serve content on the victim's subdomain.
#
# CNAME substring -> (service name, text that appears on the service's
# "no such site/bucket/app" page, or None if only the DNS check applies).
# Based on the community list at github.com/EdOverflow/can-i-take-over-xyz.
TAKEOVER_SERVICES = {
    "s3.amazonaws.com":       ("AWS S3 bucket", "NoSuchBucket"),
    "s3-website":             ("AWS S3 bucket", "NoSuchBucket"),
    "github.io":              ("GitHub Pages site", "There isn't a GitHub Pages site here"),
    "herokuapp.com":          ("Heroku app", "No such app"),
    "herokudns.com":          ("Heroku app", "No such app"),
    "azurewebsites.net":      ("Azure App Service", "404 Web Site not found"),
    "cloudapp.net":           ("Azure cloud service", None),
    "cloudapp.azure.com":     ("Azure cloud service", None),
    "trafficmanager.net":     ("Azure Traffic Manager profile", None),
    "blob.core.windows.net":  ("Azure blob storage", None),
    "bitbucket.io":           ("Bitbucket site", "Repository not found"),
    "readthedocs.io":         ("Read the Docs project", "unknown to Read the Docs"),
    "surge.sh":               ("Surge.sh project", "project not found"),
    "pantheonsite.io":        ("Pantheon site", "404 error unknown site"),
    "myshopify.com":          ("Shopify store", "Sorry, this shop is currently unavailable"),
    "zendesk.com":            ("Zendesk help center", "Help Center Closed"),
    "fastly.net":             ("Fastly service", "Fastly error: unknown domain"),
}

TAKEOVER_ACTION = "Remove or update the DNS record to prevent potential misuse"


def match_service(cname):
    """Return (service name, fingerprint) if `cname` belongs to a known
    takeover-prone service, else None."""
    for pattern, service in TAKEOVER_SERVICES.items():
        if pattern in cname:
            return service
    return None


def check_takeover(info):
    """Return a description of the takeover risk for one subdomain, or None.

    Two independent signals:
      1. Dangling CNAME - the alias target does not exist in DNS at all.
         Whoever registers that name controls this subdomain.
      2. The CNAME points at a known hosting service, and the service's own
         "nothing configured here" page is served on the subdomain - the
         resource was deleted but the DNS record was left behind.
    """
    cname = info["cname"]
    if not cname:
        return None

    service = match_service(cname)

    if info["dangling"]:
        if service:
            return f"CNAME record points to a non-existent {service[0]} ({cname})"
        return f"CNAME record points to {cname}, which does not exist (dangling record)"

    if service and service[1] and info["ips"]:
        # Single quick attempt: this is a probe, not a data source we depend on.
        response, _ = fetch(f"http://{info['name']}", timeout=SSL_TIMEOUT, retries=1)
        if response is not None and service[1] in response.text:
            return (f"CNAME record points to an unclaimed {service[0]} ({cname}) - "
                    f"the service answers \"{service[1]}\"")

    return None


def get_certificate(name):
    """Connect to `name` on port 443 and describe its SSL certificate.

    Returns one human-readable string. The default SSL context verifies the
    certificate chain and hostname, so a failed verification is itself a
    finding (expired, self-signed, or issued for a different name).
    """
    context = ssl.create_default_context()
    try:
        with socket.create_connection((name, 443), timeout=SSL_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=name) as tls:
                cert = tls.getpeercert()
    # Order matters: the verification error is a subclass of SSLError,
    # and every one of these is a subclass of OSError.
    except ssl.SSLCertVerificationError as error:
        return f"Invalid - {error.verify_message}"
    except ssl.SSLError as error:
        return f"TLS handshake failed ({error.reason or 'unknown reason'})"
    except TimeoutError:
        return f"Not found (no answer on port 443 within {SSL_TIMEOUT} s)"
    except ConnectionRefusedError:
        return "Not found (port 443 closed)"
    except OSError as error:
        return f"Not found (could not connect: {error.strerror or type(error).__name__})"

    # notAfter looks like "Mar  1 12:00:00 2030 GMT"; the ssl module parses it.
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days_left = (expires - datetime.now(timezone.utc)).days

    # issuer is a tuple of RDNs, each a tuple of (key, value) pairs.
    issuer_fields = dict(pair for rdn in cert.get("issuer", ()) for pair in rdn)
    issuer = issuer_fields.get("organizationName") or issuer_fields.get("commonName", "unknown")

    summary = f"Valid until {expires:%Y-%m-%d} (issuer: {issuer})"
    if days_left <= EXPIRY_WARNING_DAYS:
        summary += f" - expires in {days_left} days"
    return summary


def analyse_subdomain(name):
    """Gather everything we report about one subdomain into a dict."""
    info = {"name": name}
    info.update(resolve_host(name))
    # Only attempt TLS when the name resolves; otherwise there's nothing to reach.
    info["ssl"] = get_certificate(name) if info["ips"] else "Not checked (name does not resolve)"
    info["takeover"] = check_takeover(info)
    return info


def format_takeover_section(results):
    """Return report lines summarising subdomain takeover findings."""
    with_cname = sum(1 for info in results if info["cname"])
    risky = [info for info in results if info["takeover"]]

    lines = [
        "",
        "Potential Subdomain Takeover Risks:",
        f"  ({len(results)} subdomains checked, {with_cname} with CNAME records, "
        f"{len(risky)} potential risks)",
    ]
    if not risky:
        lines.append("  None found.")
    for info in risky:
        lines.append(f"  - Subdomain: {info['name']}")
        lines.append(f"    {info['takeover']}")
        lines.append(f"    Recommended Action: {TAKEOVER_ACTION}")
    return lines


def format_subdomain(info):
    """Return the report lines for one analysed subdomain."""
    if info["ips"]:
        address = ", ".join(info["ips"])
    else:
        address = f"not resolved - {info['error']}"
    lines = [f"  - {info['name']} (IP: {address})"]
    if info["cname"]:
        lines.append(f"    CNAME: {info['cname']}")
    lines.append(f"    SSL Certificate: {info['ssl']}")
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
        lines.append(f"  ... and {len(subdomains) - MAX_SUBDOMAINS} more (not checked)")

    lines.extend(format_takeover_section(results))
    return lines