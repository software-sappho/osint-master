"""Shared HTTP access: one place where all network requests happen."""

import requests

# Identify the tool honestly rather than pretending to be a browser.
USER_AGENT = "osintmaster/1.0 (Zone01 educational OSINT project)"

# Seconds to wait before giving up on a server that isn't answering.
TIMEOUT = 10


def fetch(url, params=None):
    """Fetch `url`. Return (response, None) on success, (None, reason) on failure.

    Returning the reason rather than just None lets the lookups tell the
    user *why* a source was unavailable instead of saying "unavailable".
    """
    try:
        response = requests.get(
            url,
            params=params,
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
    except requests.Timeout:
        return None, f"no reply within {TIMEOUT} seconds"
    except requests.ConnectionError as error:
        # ConnectionError covers DNS failure and refused connections too,
        # so inspect the message to tell the user which one happened.
        text = str(error).lower()
        if "nodename" in text or "name or service not known" in text or "getaddrinfo" in text:
            return None, "DNS lookup failed for this host"
        if "refused" in text:
            return None, "connection refused by the server"
        return None, "no network connection"
    except requests.RequestException as error:
        # Anything else requests can raise (bad URL, too many redirects).
        return None, f"request failed: {type(error).__name__}"
    return response, None


def get_json(url, params=None):
    """Fetch `url` and return (parsed JSON, None), or (None, reason) on failure."""
    response, reason = fetch(url, params)
    if response is None:
        return None, reason
    try:
        return response.json(), None
    except ValueError:
        # Server answered, but the body wasn't valid JSON.
        return None, "server replied with a non-JSON body"