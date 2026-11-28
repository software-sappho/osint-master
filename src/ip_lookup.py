"""IP address lookup: geolocation, ISP and network ownership."""

import ipaddress

from http_client import get_json

# Free, no key, no registration. Documented at https://ip-api.com/docs
API_URL = "http://ip-api.com/json/"

# Fields requested from the API, in the order we report them.
FIELDS = "status,message,country,regionName,city,isp,org,as,reverse,proxy,hosting,query"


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
    # infrastructure and anonymising services rather than end users.
    lines.append(f"Hosting/datacentre: {'Yes' if data.get('hosting') else 'No'}")
    lines.append(f"Proxy or VPN: {'Yes' if data.get('proxy') else 'No'}")

    return lines