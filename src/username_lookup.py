"""Username lookup: check whether a username exists on public platforms."""

from http_client import fetch
from http_client import get_json

# Platform name -> (profile URL pattern, detection method, body marker).
#
# "status" means a plain HTTP code check is reliable on that site:
#   200 = the profile rendered, 404 = no such user.
# "body" means the site answers 200 even for missing users, so we have to
#   search the page text for a marker that only appears on a "no such
#   user" page. The marker is None for status-based platforms.
PLATFORMS = {
    "GitHub":   ("https://github.com/{}", "status", None),
    "Pastebin": ("https://pastebin.com/u/{}", "status", None),
    "Keybase":  ("https://keybase.io/{}", "status", None),
    "Dev.to":   ("https://dev.to/{}", "status", None),
    "GitLab":   ("https://gitlab.com/{}", "status", None),
}


def check_platform(name, url_pattern, method, marker, username):
    """Return a report line saying whether `username` exists on `name`."""
    url = url_pattern.format(username)
    response, reason = fetch(url)

    # One unreachable platform must not abort the other four.
    if response is None:
        return f"{name}: could not check ({reason})"

    if method == "body":
        if marker in response.text:
            return f"{name}: Not found"
        return f"{name}: Found - {url}"

    if response.status_code == 200:
        return f"{name}: Found - {url}"
    if response.status_code == 404:
        return f"{name}: Not found"
    # 403 and 429 usually mean the site blocked or rate-limited us, not
    # that the account is missing. Saying "not found" here would be a lie.
    return f"{name}: Inconclusive (HTTP {response.status_code})"



def github_profile(username):
    """Return report lines with public profile data from GitHub's API.

    GitHub's REST API is keyless for public data at 60 requests/hour.
    This covers the brief's "bio, activity status, follower count".
    """
    data, reason = get_json(f"https://api.github.com/users/{username}")

    if data is None:
        return [f"GitHub profile: unavailable ({reason})"]
    if data.get("message") == "Not Found":
        return []

    return [
        "",
        "--- GitHub public profile ---",
        f"Name: {data.get('name') or 'Not set'}",
        f"Bio: {data.get('bio') or 'Not set'}",
        f"Followers: {data.get('followers', 0)}",
        f"Public repos: {data.get('public_repos', 0)}",
        f"Account created: {data.get('created_at', 'Unknown')[:10]}",
        f"Last activity: {data.get('updated_at', 'Unknown')[:10]}",
    ]


def lookup_username(target):
    """Return a list of report lines describing where `target` has accounts."""
    lines = ["=== Username Lookup ===", f"Target: {target}", ""]

    # Each dictionary value is a 3-tuple, unpacked directly in the loop.
    for name, (url_pattern, method, marker) in PLATFORMS.items():
        lines.append(check_platform(name, url_pattern, method, marker, target))

    lines.append("")
    lines.append("Note: results are indicative, not proof. Some platforms")
    lines.append("block automated checks or return misleading status codes.")

    lines.extend(github_profile(target))

    return lines
