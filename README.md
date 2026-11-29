# OSINT-Master

A command-line tool for **passive reconnaissance** using publicly available data. Given an IP address, a username or a domain, it collects what the public internet already says about that target and saves the results to a file.

Built for the Zone01 OSINT-Master project in Python 3, using only the standard library plus `requests` and `dnspython`. All lookup logic is implemented in this repository with direct HTTP and DNS calls. It does **not** wrap theHarvester, Sherlock, subfinder, amass or any other OSINT tool, and it needs **no API keys and no paid services**.

> ⚠️ **Read [Ethical and legal use](#ethical-and-legal-use) before running this tool.** Only investigate targets you own or have explicit written permission to assess.

---

## Contents

- [Features](#features)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Usage](#usage)
- [Examples](#examples)
- [Output format and location](#output-format-and-location)
- [Data sources and APIs](#data-sources-and-apis)
- [How it works](#how-it-works)
- [Error handling and rate limits](#error-handling-and-rate-limits)
- [Running the tests](#running-the-tests)
- [Ethical and legal use](#ethical-and-legal-use)
- [Troubleshooting](#troubleshooting)
- [Known limitations](#known-limitations)
- [Project structure](#project-structure)

---

## Features

| Option | Target | What it reports |
|---|---|---|
| `-i` | IP address (IPv4 or IPv6) | ISP, organisation, ASN, city, region, country, reverse DNS, hosting/proxy flags, and **abuse history** from three DNS blocklists (Spamhaus ZEN, SpamCop, DroneBL) |
| `-u` | Username | Whether the username exists on **GitHub, GitLab, Pastebin, Keybase and Dev.to**, plus the GitHub public profile: name, bio, follower count, public repos, account creation date and last profile update |
| `-d` | Domain | Subdomains from Certificate Transparency logs; for each one its **IP addresses, CNAME and SSL certificate** (expiry, issuer or why it fails verification); and **potential subdomain takeover risks** with a recommended action |
| `-o` | File name | Where to save the report (see [Output](#output-format-and-location)) |

Every report is printed to the terminal and saved to the output file.

---

## Prerequisites

- **Linux** (developed and tested on Ubuntu in a virtual machine; macOS should also work)
- **Python 3.10 or newer**: check with `python3 --version` (Ubuntu 22.04+ and current Kali include it)
- **pip** and **venv**: on Debian/Ubuntu, `sudo apt install python3-pip python3-venv`
- **Internet access**: outbound HTTPS (443), HTTP (80) and DNS (53)

**Recommended:** run the tool inside a virtual machine (VirtualBox, VMware or KVM). That keeps reconnaissance traffic and results separate from your personal system, gives you snapshots to roll back to, and lets you watch the tool's network traffic.

---

## Installation

```sh
# 1. Clone the repository
git clone https://github.com/software-sappho/osint-master.git
cd osint-master

# 2. Create and activate a virtual environment (keeps dependencies isolated)
python3 -m venv .venv
source .venv/bin/activate

# 3. Install the two dependencies
pip install -r requirements.txt

# 4. Check that it runs
./osintmaster --help
```

**Optional:** to type `osintmaster` from any directory, link the launcher into a folder on your `PATH`:

```sh
mkdir -p ~/.local/bin
ln -s "$(pwd)/osintmaster" ~/.local/bin/osintmaster
osintmaster --help
```

The launcher runs `python3 src/main.py`, so `python3 src/main.py --help` also works. If you installed into a virtual environment, activate it first (`source .venv/bin/activate`) so `python3` can find `requests` and `dnspython`.

### Configuration

**None required.** Every data source is free and keyless, so there are no API keys, `.env` files or accounts to set up. Timeouts and limits are constants at the top of each module, if you want to change them:

| Setting | File | Default |
|---|---|---|
| HTTP timeout / retries | `src/http_client.py` | 20 s, 3 attempts, 2 s between |
| DNS timeout | `src/dns_client.py` | 5 s |
| Max subdomains inspected | `src/domain_enum.py` | 25 |
| TLS connect timeout | `src/domain_enum.py` | 5 s |
| Parallel subdomain checks | `src/domain_enum.py` | 10 threads |

---

## Usage

```
$ ./osintmaster --help
usage: osintmaster [-h] (-i IP | -u USERNAME | -d DOMAIN) -o FILE

Welcome to osintmaster multi-function Tool

options:
  -h, --help   show this help message and exit
  -i IP        Search information by IP address
  -u USERNAME  Search information by username
  -d DOMAIN    Enumerate subdomains and check takeover risks
  -o FILE      File name to save output
```

| Option | Required | Description |
|---|---|---|
| `-i IP` | one of `-i`/`-u`/`-d` | IPv4 or IPv6 address, e.g. `8.8.8.8` |
| `-u USERNAME` | one of `-i`/`-u`/`-d` | Username without a leading `@`, e.g. `torvalds` |
| `-d DOMAIN` | one of `-i`/`-u`/`-d` | Domain name without `http://`, e.g. `example.com` (case and a trailing dot are normalised) |
| `-o FILE` | **yes** | Output file name. A bare name such as `result.txt` is saved in `output/`; a path such as `./result.txt` or `/tmp/r.txt` is used exactly as given |
| `-h`, `--help` | no | Show the help message |

Exactly one of `-i`, `-u` or `-d` is accepted per run. Invalid input (e.g. `-i 999.1.1.1`, `-d 8.8.8.8`) is rejected before any network request is made.

---

## Examples

All output below is real output from the tool.

### IP address

```
$ ./osintmaster -i 8.8.8.8 -o result1.txt
=== IP Address Lookup ===
Target: 8.8.8.8

ISP: Google LLC
Organisation: Google Public DNS
ASN: AS15169 Google LLC
City: Ashburn
Region: Virginia
Country: United States
Reverse DNS: dns.google

Hosting/datacentre (ip-api): Yes
Flagged as proxy/VPN/Tor (ip-api): Yes

Known Issues: No reported abuse (2 of 3 blocklists checked)
  Spamhaus ZEN: query refused (blocklist rejects queries from public DNS resolvers)
  SpamCop: not listed
  DroneBL: not listed
Data saved in /home/user/osint-master/output/result1.txt
```

The Spamhaus refusal above is expected when your system resolves DNS through a large public resolver; see [Troubleshooting](#troubleshooting).

### Username

```
$ ./osintmaster -u torvalds -o result2.txt
=== Username Lookup ===
Target: torvalds

GitHub: Found - https://github.com/torvalds
Pastebin: Found - https://pastebin.com/u/torvalds
Keybase: Found - https://keybase.io/torvalds
Dev.to: Not found
GitLab: Found - https://gitlab.com/torvalds

Note: results are indicative, not proof. Some platforms
block automated checks or return misleading status codes.

--- GitHub public profile ---
Name: Linus Torvalds
Bio: Not set
Followers: 333673
Public repos: 13
Account created: 2011-09-03
Last activity: 2026-11-01
Data saved in /home/user/osint-master/output/result2.txt
```

Each platform line is one of: `Found - <url>`, `Not found`, `Inconclusive (HTTP <code>)` (the site blocked or rate-limited the check), or `could not check (<reason>)` (network failure).

### Domain and subdomains

```
$ ./osintmaster -d example.com -o result3.txt
Checking 6 subdomains...
=== Domain Enumeration ===
Main domain: example.com

Subdomains found: 6

  - dev.example.com (IP: not resolved - no A/AAAA records)
    SSL Certificate: Not checked (name does not resolve)
  - emudhra-lab.example.com (IP: not resolved - no A/AAAA records)
    SSL Certificate: Not checked (name does not resolve)
  - m.example.com (IP: not resolved - no A/AAAA records)
    SSL Certificate: Not checked (name does not resolve)
  - products.example.com (IP: not resolved - no A/AAAA records)
    SSL Certificate: Not checked (name does not resolve)
  - support.example.com (IP: not resolved - no A/AAAA records)
    SSL Certificate: Not checked (name does not resolve)
  - www.example.com (IP: 104.20.23.154, 172.66.147.243)
    SSL Certificate: Valid until 2027-02-22 (issuer: SSL Corporation)

Potential Subdomain Takeover Risks:
  (6 subdomains checked, 0 with CNAME records, 0 potential risks)
  None found.
Data saved in /home/user/osint-master/output/result3.txt
```

Subdomains with a CNAME show an extra `CNAME: <target>` line. The SSL line can also read, for example, `Invalid - certificate has expired`, `Invalid - Hostname mismatch, ...`, `Invalid - self-signed certificate`, or `Not found (port 443 closed)`. When a risk is found, it is reported like this:

```
Potential Subdomain Takeover Risks:
  (12 subdomains checked, 3 with CNAME records, 1 potential risks)
  - Subdomain: test.example.com
    CNAME record points to a non-existent AWS S3 bucket (gone-bucket.s3.amazonaws.com)
    Recommended Action: Remove or update the DNS record to prevent potential misuse
```

(This risk output is illustrative; the unit tests in `tests/` produce it from simulated DNS data, because real vulnerable domains are rare and must not be targeted without permission.)

---

## Output format and location

- **Format:** plain UTF-8 text, the same lines shown in the terminal. Each report starts with a `=== ... ===` header and the target, then `Key: value` lines grouped into blank-line-separated sections. Errors appear in the report as `Error: ...` lines, so a saved file always explains what happened.
- **Location:**
  - `-o result.txt` (bare file name) → saved as **`output/result.txt`** inside the project directory, whatever directory you run from.
  - `-o ./result.txt` or `-o /tmp/result.txt` (contains a directory) → saved exactly there.
  - The final line always prints the full path: `Data saved in <path>`.
- An existing file with the same name is overwritten.
- `output/` is in the repository (via `output/.gitkeep`), but its contents are git-ignored so reconnaissance results are never committed by accident.
- The progress line (`Checking N subdomains...`) goes to stderr and is not saved in the report.

---

## Data sources and APIs

No source needs a key, an account or a credit card.

| Source | Used for | Endpoint / method | Limits and terms | Contacts the target? |
|---|---|---|---|---|
| [ip-api.com](https://ip-api.com/docs) | IP geolocation, ISP, ASN, reverse DNS, proxy/hosting flags | `GET http://ip-api.com/json/<ip>` | 45 requests/min per IP; free for **non-commercial** use only; the free tier is **HTTP only** (no HTTPS) | No |
| Spamhaus ZEN, SpamCop, DroneBL | IP abuse history (spam sources, infected hosts, hijacked ranges) | DNS `A` query for `<reversed-ip>.<zone>` | Free for low-volume, non-commercial use. Spamhaus refuses queries arriving via large public resolvers | No |
| [crt.sh](https://crt.sh) | Subdomain discovery from Certificate Transparency logs | `GET https://crt.sh/?q=%.<domain>&output=json` | No published limit; often slow or returns HTTP 502/503 under load | No |
| DNS (system resolver) | Subdomain A/AAAA and CNAME records | `dnspython` queries | None in practice | No (queries go to your resolver) |
| The subdomain itself, port 443 | SSL certificate details | TLS handshake (`ssl` standard library) | n/a | **Yes**: a normal HTTPS connection |
| The subdomain itself, port 80 | Takeover fingerprint, only for CNAMEs into known hosting services | `GET http://<subdomain>` | n/a | **Yes**: one HTTP request |
| github.com, gitlab.com, pastebin.com, keybase.io, dev.to | Username presence | `GET` profile URL and check the HTTP status | Undocumented; sites may block or rate-limit automated requests | Visits public profile pages |
| [GitHub REST API](https://docs.github.com/en/rest/users/users) | Public profile (bio, followers, repos, dates) | `GET https://api.github.com/users/<name>` | **60 requests/hour per IP** without a key | No |

**Passive vs. active:** the IP and username lookups, and subdomain discovery, are passive. They only query third-party services, never the target's own servers. The domain mode's SSL and takeover checks are **active but non-intrusive**: they make ordinary connections, like a browser would, to subdomains that resolve. No port scanning, brute forcing or exploitation is done.

Every HTTP request identifies itself honestly with the User-Agent `osintmaster/1.0 (Zone01 educational OSINT project)`.

---

## How it works

### Architecture

```
src/main.py            CLI parsing (argparse), dispatches to one lookup module
  ├─ ip_lookup.py      ip-api.com geolocation + DNSBL abuse checks
  ├─ username_lookup.py  per-platform HTTP status checks + GitHub API profile
  ├─ domain_enum.py    crt.sh → DNS → TLS → takeover analysis
  ├─ http_client.py    the only place HTTP requests are made (timeouts, retries, error reasons)
  ├─ dns_client.py     the shared DNS resolver (timeout, fallback nameservers)
  └─ report.py         prints the report and writes it to the output file
```

Each lookup module returns a list of report lines; `report.py` prints them and saves them in one pass. Network access is centralised in `http_client.py` and `dns_client.py`, so timeouts, retries and error messages are consistent everywhere.

### IP lookup

1. Validate the input with Python's `ipaddress` module.
2. Ask ip-api.com for location and network data. The API reports its own failures (e.g. private ranges) in the response body, and these are shown as `Lookup failed: ...`.
3. **Blocklists:** reverse the IPv4 octets and look them up under each DNSBL zone: `1.2.3.4` becomes `4.3.2.1.zen.spamhaus.org`. NXDOMAIN means not listed; an answer in `127.0.0.0/8` means listed. Spamhaus `127.255.255.x` answers mean "query refused" and are not counted as a listing. Spamhaus PBL entries (ISP policy for home ranges) are reported but not counted as abuse. The summary states how many lists were actually checked.

### Username lookup

1. For each platform, request the public profile URL. HTTP 200 = found and 404 = not found. Anything else (403, 429, a redirect to a login page) is reported as **Inconclusive**, never as "Not found", because it usually means the site blocked the check.
2. Query the GitHub REST API for public profile fields.

### Domain enumeration

1. **Discover:** query crt.sh, which indexes every publicly trusted certificate. Names from the certificates are cleaned up: e-mail addresses, free-text CA names and lookalike domains (e.g. `testexample.com`) are dropped, wildcards (`*.`) are stripped, and duplicates are merged.
2. **Resolve:** for up to 25 subdomains, in parallel, query the `CNAME` record first, so the alias target is known even if it no longer exists, then `A` (or `AAAA`).
3. **Certificates:** for names that resolve, perform a verified TLS handshake on port 443. Report the expiry date and issuer, or the verification failure reason. Certificates expiring within 30 days are flagged.
4. **Takeover analysis.** A subdomain takeover happens when DNS still points at a third-party resource (a cloud bucket, a hosted site) that has been deleted. Anyone who re-creates that resource then controls content on the victim's subdomain. Two signals are checked:
   - **Dangling CNAME:** the CNAME target returns NXDOMAIN, so the record points at nothing.
   - **Unclaimed service:** the CNAME points at a known takeover-prone service (AWS S3, GitHub Pages, Heroku, Azure, Bitbucket, Read the Docs, Surge, Pantheon, Shopify, Zendesk, Fastly), and the subdomain serves that service's "no such site/bucket" page. The fingerprints are based on the community-maintained [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) list.

   **Mitigation** (shown as the Recommended Action): delete DNS records when you decommission the resource they point to, and audit CNAMEs regularly.

---

## Error handling and rate limits

- **Input validation:** IP addresses are validated with `ipaddress`. Domains are checked label by label, and IP addresses are rejected for `-d`. Invalid input produces an `Error:` line without making any network request.
- **Timeouts:** HTTP requests time out after 20 s, DNS lookups after 5 s, TLS connections after 5 s.
- **Retries:** HTTP 5xx responses and network timeouts are retried up to 3 times, 2 s apart. DNS failures and refused connections are not retried, because retrying won't help.
- **Specific reasons:** failures are reported as e.g. `no reply within 20 seconds`, `DNS lookup failed for this host`, `connection refused by the server`, `server error (HTTP 502)`.
- **Partial failure never aborts the report:** each platform, blocklist and subdomain is checked independently. If ip-api is down, blocklists still run. A report file is always written, even if it only contains an error line.
- **Rate limits:** in the username check, platforms that answer 403/429 are reported as `Inconclusive (HTTP 429)` rather than misread as "not found". The tool makes only a handful of requests per run, well inside ip-api's 45/min, but see the GitHub limit under [Known limitations](#known-limitations).
- **Output file errors:** if the file cannot be written, the report has already been printed to the terminal and an error goes to stderr.

---

## Running the tests

```sh
python3 -m unittest discover -s tests -v
```

The tests run offline. They feed the domain logic simulated DNS and HTTP responses to cover subdomain name cleanup, domain validation, dangling-CNAME detection and service fingerprint detection, including the cases that should *not* be flagged.

---

## Ethical and legal use

> **Disclaimer:** This tool was built for educational purposes, as part of the Zone01 curriculum. You are solely responsible for how you use it. The author and the institution accept no liability for misuse.

**Rules for using this tool:**

1. **Get permission.** Only investigate IPs, domains and accounts that you own, or that you have **explicit, written authorisation** to assess (e.g. a signed penetration-testing scope, or a bug bounty programme whose rules cover the target).
2. **Respect privacy.** Information being public does not make every use of it acceptable. Putting scattered public facts together can build a profile of a person that none of the facts reveals alone; publishing that is **doxing**, which is harmful and illegal in many places. Collect only what you need for a legitimate purpose.
3. **Store results securely.** Reports can contain personal data. Keep them on an encrypted disk or inside your VM, don't commit them (the `output/` folder is git-ignored for this reason), and delete them when you no longer need them.
4. **Follow the law.** In the EU, personal data, including usernames and profile data, falls under the **GDPR**, so you need a lawful basis to process it. In the US, the **Computer Fraud and Abuse Act (CFAA)** prohibits accessing systems without authorisation. Other countries have equivalent laws (e.g. the UK Computer Misuse Act). Respect each data source's Terms of Use.
5. **Report responsibly.** If you find a vulnerability such as a takeover-prone subdomain, **do not exploit it** (do not claim the bucket or app). Notify the owner privately, via their `security.txt`, security contact or bug bounty programme, and give them time to fix it before saying anything publicly.
6. **Use it defensively.** The best use of this tool is on your own organisation: find exposed subdomains, dangling DNS records, expiring certificates and over-shared staff accounts before an attacker does.

---

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| `ModuleNotFoundError: No module named 'requests'` (or `'dns'`) | Dependencies aren't installed in the Python being used. Activate the venv (`source .venv/bin/activate`) and run `pip install -r requirements.txt`. |
| `python3 -m venv .venv` fails with `ensurepip is not available` | The venv module isn't installed (common on fresh Ubuntu/Debian). Run `sudo apt install python3-venv` (or `python3.12-venv`, matching your version), delete the half-made `.venv` folder, and create it again. |
| `./osintmaster: Permission denied` | The execute bit was lost (e.g. when copying files). Run `chmod +x osintmaster`, or use `python3 src/main.py ...`. |
| `osintmaster: command not found` | It isn't on your `PATH`. Use `./osintmaster` from the project directory, or create the symlink shown in [Installation](#installation). |
| `Error: could not query crt.sh (server error (HTTP 502))` | crt.sh is overloaded; this is common for large domains. Wait a minute and retry, or try a smaller domain. |
| Domain mode is slow (20–60 s) | crt.sh can take a long time to answer for domains with many certificates. Subdomain checks run in parallel and add only a few seconds. |
| `Spamhaus ZEN: query refused (...)` | Spamhaus blocks queries from large public resolvers such as 8.8.8.8 and 1.1.1.1 (systemd-resolved often forwards to one). The other lists still work. To include Spamhaus, use your ISP's resolver or run a local recursive resolver (e.g. `unbound`). |
| `GitHub profile: unavailable (...)` or the profile shows all zeros | You've probably hit GitHub's 60 requests/hour limit for your IP (common on shared networks). Wait for the hour to reset. See [Known limitations](#known-limitations). |
| A platform shows `Inconclusive (HTTP 403)` or `(HTTP 429)` | The site blocked or rate-limited the automated request. Check manually in a browser. |
| `could not check (DNS lookup failed for this host)` | Your machine can't resolve that site. Check your VM's network and DNS settings (`resolvectl status`). |
| I can't find my output file | Bare file names are saved in `output/`. The last line of the run prints the full path. |

---

## Known limitations

- **Username platforms:** five developer and community platforms are checked (GitHub, GitLab, Pastebin, Keybase, Dev.to). Facebook, Instagram, LinkedIn and X/Twitter are **deliberately not included**: they need a login to view profiles and actively block automated checks, so any result would be unreliable.
- **Username format:** enter the username without a leading `@`. The value is put into each profile URL as-is, so `@name` is reported as not found everywhere.
- **GitLab:** GitLab redirects unknown users to its sign-in page, so a missing GitLab account shows as `Inconclusive (HTTP 403)` rather than `Not found`.
- **GitHub rate limit:** the keyless API allows 60 requests/hour per IP address. When the limit is exceeded, the GitHub profile section can show placeholder values (`Followers: 0`, `Bio: Not set`, `Account created: Unknown`) instead of an error. Treat a profile of all zeros as rate limiting.
- **"Last activity"** is GitHub's `updated_at` field: the last time the *profile* changed, not the last commit or post.
- **Profile data** (bio, followers, activity) comes from GitHub only; the other platforms are presence checks.
- **Subdomain discovery** relies on crt.sh alone. Subdomains that never had a publicly trusted certificate (internal names, or names covered only by a wildcard certificate) are not found. If crt.sh is unavailable, domain mode reports the error and stops.
- **Max 25 subdomains** (in alphabetical order) are resolved and inspected per run. The total found is always shown.
- **Takeover detection** checks only the first CNAME hop against a fixed list of services. NS- and MX-record takeovers are not checked. A "None found" result is not a guarantee of safety.
- **Blocklists** are checked for IPv4 only, and Spamhaus may refuse queries depending on your DNS resolver (see Troubleshooting).
- **ip-api.com** is queried over plain HTTP (its free tier offers no HTTPS), so the queried IP is visible to anyone on the network path. Its geolocation is approximate (city level at best), and its proxy/hosting flags are its own heuristics. It flags Google's 8.8.8.8 as a proxy, for example.
- **Accuracy:** all results are indicative. Accounts with the same username may belong to different people, and every data source can be stale or wrong.

---

## Project structure

```
osint-master/
├── osintmaster            # executable launcher (runs src/main.py)
├── requirements.txt       # requests, dnspython
├── README.md
├── .gitignore             # ignores output contents, venvs, caches
├── src/
│   ├── main.py            # CLI entry point and argument parsing
│   ├── ip_lookup.py       # IP geolocation and blocklist checks
│   ├── username_lookup.py # platform presence and GitHub profile
│   ├── domain_enum.py     # subdomains, DNS, SSL, takeover analysis
│   ├── http_client.py     # shared HTTP access
│   ├── dns_client.py      # shared DNS resolver
│   └── report.py          # terminal output and file writing
├── tests/
│   └── test_domain_enum.py  # offline unit tests (mocked DNS/HTTP)
└── output/                # reports are saved here (contents git-ignored)
```
