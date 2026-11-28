"""Username lookup: check whether a username exists on public platforms."""

from http_client import fetch

# Platform name -> (profile URL pattern, detection method, body marker).
#
# "status" means a plain HTTP code check is reliable on that site:
#   200 = the profile rendered, 404 = no such user.
# "body" means the site answers 200 even for missing users, so we have to
#   search the page text for a marker that only appears on a "no such
#   user" page. The marker is None for status-based platforms.
PLATFORMS = {
    "GitHub":    ("https://github.com/{}", "status", None),
    "Reddit":    ("https://www.reddit.com/user/{}/about.json", "status", None),
    "GitLab":    ("https://gitlab.com/{}", "status", None),
    "Instagram": ("https://www.instagram.com/{}/", "status", None),
    "Pastebin":  ("https://pastebin.com/u/{}", "body", "Not Found (#404)"),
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


def lookup_username(target):
    """Return a list of report lines describing where `target` has accounts."""
    lines = ["=== Username Lookup ===", f"Target: {target}", ""]

    # Each dictionary value is a 3-tuple, unpacked directly in the loop.
    for name, (url_pattern, method, marker) in PLATFORMS.items():
        lines.append(check_platform(name, url_pattern, method, marker, target))

    lines.append("")
    lines.append("Note: results are indicative, not proof. Some platforms")
    lines.append("block automated checks or return misleading status codes.")

    return lines