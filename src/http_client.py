"""Shared HTTP access: one place where all network requests happen."""

import requests

# Identify the tool honestly rather than pretending to be a browser.
USER_AGENT = "osintmaster/1.0 (Zone01 educational OSINT project)"

# Seconds to wait before giving up on a server that isn't answering.
TIMEOUT = 10


def get_json(url, params=None):
    """Fetch `url` and return the parsed JSON, or None if anything fails.

    Returning None rather than raising keeps the lookups simple: they
    check for None and report the source as unavailable, so the tool
    still produces a report when one API is down or offline.
    """
    data = fetch(url, params)
    if data is None:
        return None
    try:
        return data.json()
    except ValueError:
        # Server answered, but the body wasn't valid JSON.
        return None


def fetch(url, params=None):
    """Fetch `url` and return the raw response object, or None if it failed.

    Used directly by the username lookup, which needs the status code
    and body text rather than JSON.
    """
    try:
        response = requests.get(
            url,
            params=params,
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
    except requests.RequestException:
        # Covers no network, DNS failure, timeout, refused connection.
        return None
    return response