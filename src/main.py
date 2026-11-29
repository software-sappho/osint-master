#!/usr/bin/env python3
"""osintmaster - passive OSINT reconnaissance CLI."""

import argparse
import sys
from report import write_report
from ip_lookup import lookup_ip
from username_lookup import lookup_username
from domain_enum import enumerate_domain


def build_parser():
    """Define the command-line options the project brief fixes."""
    parser = argparse.ArgumentParser(
        prog="osintmaster",
        description="Welcome to osintmaster multi-function Tool",
    )
    # Exactly one search mode per run: -i, -u, or -d.
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("-i", metavar="IP", help="Search information by IP address")
    mode.add_argument("-u", metavar="USERNAME", help="Search information by username")
    mode.add_argument("-d", metavar="DOMAIN", help="Enumerate subdomains and check takeover risks")
    parser.add_argument("-o", metavar="FILE", required=True, help="File name to save output")
    return parser


def main():
    args = build_parser().parse_args()

    if args.i:
        lines = lookup_ip(args.i)
    elif args.u:
        lines = lookup_username(args.u)
    else:
        lines = enumerate_domain(args.d)

    # write_report prints every line and saves them all in one pass.
    write_report(lines, args.o)


if __name__ == "__main__":
    sys.exit(main())