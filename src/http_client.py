"""Shared HTTP access: one place where all network requests happen."""

import time

import requests

# Identify the tool honestly rather than pretending to be a browser.
USER_AGENT = "osintmaster/1.0 (Zone01 educational OSINT project)"

# Seconds to wait before giving up on a server that isn't answering.
TIMEOUT = 20

# Free services such as crt.sh intermittently return 502/503 under load,
# so retry server-side errors with a short pause before giving up.
RETRIES = 3
RETRY_WAIT = 2


def fetch(url, params=None, allow_redirects=True, timeout=TIMEOUT, retries=RETRIES):
    """Fetch `url`. Return (response, None) on success, (None, reason) on failure.

    `allow_redirects=False` is for checks where a redirect is itself the
    answer. `timeout` and `retries` can be lowered for quick probes (such as
    takeover fingerprint checks) where waiting a minute is not worth it.
    """
    last_reason = "unknown error"

    for attempt in range(retries):
        try:
            response = requests.get(
                url,
                params=params,
                headers={"User-Agent": USER_AGENT},
                timeout=timeout,
                allow_redirects=allow_redirects,
            )
        except requests.Timeout:
            last_reason = f"no reply within {timeout} seconds"
        except requests.ConnectionError as error:
            # ConnectionError covers DNS failure and refused connections too,
            # so inspect the message to tell the user which one happened.
            text = str(error).lower()
            if ("nodename" in text or "name or service not known" in text
                    or "getaddrinfo" in text or "failed to resolve" in text
                    or "nameresolutionerror" in text):
                # Retrying a name that doesn't resolve is pointless.
                return None, "DNS lookup failed for this host"
            if "refused" in text:
                return None, "connection refused by the server"
            last_reason = "no network connection"
        except requests.RequestException as error:
            # Anything else requests can raise (bad URL, too many redirects).
            return None, f"request failed: {type(error).__name__}"
        else:
            # Runs only when no exception was raised. A 5xx means the server
            # is struggling, not that we asked wrongly, so it's worth a retry.
            if response.status_code < 500:
                return response, None
            last_reason = f"server error (HTTP {response.status_code})"

        # Wait before retrying, except after the final attempt.
        if attempt < retries - 1:
            time.sleep(RETRY_WAIT)

    return None, last_reason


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