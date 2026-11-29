"""IP address lookup: geolocation, ISP, network ownership and abuse history."""

import ipaddress

import dns.exception
import dns.resolver

from dns_client import RESOLVER
from http_client import get_json

# Free, no key, no registration. Documented at https://ip-api.com/docs
API_URL = "http://ip-api.com/json/"

# Fields requested from the API, in the order we report them.
FIELDS = "status,message,country,regionName,city,isp,org,as,reverse,proxy,hosting,query"


# DNS-based blocklists (DNSBLs) of IPs with reported abuse: spam sources,
# botnet-infected hosts, open proxies, hijacked ranges. Free for low-volume
# non-commercial queries and need no key - the lookup is a DNS query.
DNSBLS = {
    "zen.spamhaus.org": "Spamhaus ZEN",
    "bl.spamcop.net": "SpamCop",
    "dnsbl.dronebl.org": "DroneBL",
}

# Spamhaus answer codes -> meaning. 127.0.0.10/11 (PBL) only mark ranges an
# ISP says shouldn't send mail directly (e.g. home broadband): not abuse.
SPAMHAUS_CODES = {
    "127.0.0.2": "SBL - known spam source",
    "127.0.0.3": "CSS - spam source",
    "127.0.0.4": "XBL - infected/exploited host",
    "127.0.0.5": "XBL - infected/exploited host",
    "127.0.0.6": "XBL - infected/exploited host",
    "127.0.0.7": "XBL - infected/exploited host",
    "127.0.0.9": "DROP - hijacked or criminal network",
    "127.0.0.10": "PBL - end-user range (policy, not abuse)",
    "127.0.0.11": "PBL - end-user range (policy, not abuse)",
}


def dnsbl_status(ip, zone):
    """Query one blocklist for IPv4 `ip`. Return (listed, description).

    `listed` is True, False, or None when the list could not be checked.

    A DNSBL is queried by reversing the IP's octets and looking it up under
    the list's zone: 1.2.3.4 on zen.spamhaus.org -> 4.3.2.1.zen.spamhaus.org.
    NXDOMAIN means "not listed"; an answer in 127.0.0.0/8 means "listed".
    """
    query = ".".join(reversed(ip.split("."))) + "." + zone
    try:
        answer = RESOLVER.resolve(query, "A")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False, "not listed"
    except dns.exception.DNSException as error:
        return None, f"could not check ({type(error).__name__})"

    codes = sorted(record.address for record in answer)

    # 127.255.255.x is Spamhaus refusing the query - typically because it
    # arrived via a large public resolver (8.8.8.8, 1.1.1.1). Not a listing.
    if all(code.startswith("127.255.255.") for code in codes):
        return None, "query refused (blocklist rejects queries from public DNS resolvers)"

    if zone == "zen.spamhaus.org":
        meanings = sorted({SPAMHAUS_CODES.get(code, code) for code in codes})
        # A PBL-only entry is policy, not evidence of abuse.
        if all("PBL" in meaning for meaning in meanings):
            return False, f"not listed for abuse ({'; '.join(meanings)})"
        return True, "LISTED: " + "; ".join(meanings)

    return True, "LISTED (" + ", ".join(codes) + ")"


def check_blocklists(ip):
    """Return report lines summarising abuse-blocklist results for `ip`."""
    address = ipaddress.ip_address(ip)
    if address.version != 4:
        return ["Known Issues: not checked (blocklist lookups are IPv4-only in this tool)"]
    if not address.is_global:
        return ["Known Issues: not checked (private or reserved address)"]

    results = [(name, *dnsbl_status(ip, zone)) for zone, name in DNSBLS.items()]
    listed = [name for name, is_listed, _ in results if is_listed]
    checked = sum(1 for _, is_listed, _ in results if is_listed is not None)

    if listed:
        summary = f"Known Issues: listed on {len(listed)} abuse blocklist(s) - {', '.join(listed)}"
    elif checked == 0:
        summary = "Known Issues: unknown (no blocklist could be checked)"
    else:
        summary = f"Known Issues: No reported abuse ({checked} of {len(results)} blocklists checked)"
    lines = [summary]
    for name, _, description in results:
        lines.append(f"  {name}: {description}")
    return lines


def is_valid_ip(value):
    """Return True if `value` is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def lookup_ip(target):
    """Return a list of report lines describing the IP address `target`."""
    lines = ["=== IP Address Lookup ===", f"Target: {target}", ""]

    # Validate before spending a network request on bad input.
    if not is_valid_ip(target):
        lines.append("Error: not a valid IP address.")
        return lines

    lines.extend(geolocation_lines(target))
    lines.append("")
    # Independent source: still reported when ip-api is unreachable.
    lines.extend(check_blocklists(target))
    return lines


def geolocation_lines(target):
    """Return report lines with ip-api.com geolocation and network data."""
    lines = []
    # get_json returns (data, None) on success, (None, reason) on failure.
    data, reason = get_json(API_URL + target, params={"fields": FIELDS})

    if data is None:
        lines.append(f"Error: could not reach ip-api.com ({reason}).")
        return lines

    # The API reports its own failures in the body with status "fail".
    if data.get("status") != "success":
        lines.append(f"Lookup failed: {data.get('message', 'unknown reason')}")
        return lines

    lines.append(f"ISP: {data.get('isp', 'Unknown')}")
    lines.append(f"Organisation: {data.get('org') or 'Not reported'}")
    lines.append(f"ASN: {data.get('as', 'Unknown')}")
    lines.append(f"City: {data.get('city', 'Unknown')}")
    lines.append(f"Region: {data.get('regionName', 'Unknown')}")
    lines.append(f"Country: {data.get('country', 'Unknown')}")
    lines.append(f"Reverse DNS: {data.get('reverse') or 'None'}")
    lines.append("")

    # Hosting/proxy flags matter defensively: they hint at VPNs, cloud
    # infrastructure and anonymising services rather than end users. These
    # are ip-api's own heuristics, so the labels say whose opinion they are.
    lines.append(f"Hosting/datacentre (ip-api): {'Yes' if data.get('hosting') else 'No'}")
    lines.append(f"Flagged as proxy/VPN/Tor (ip-api): {'Yes' if data.get('proxy') else 'No'}")

    return lines