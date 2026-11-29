"""Shared DNS access: one resolver used by every module that queries DNS."""

import dns.resolver

# Seconds allowed for one DNS lookup, including retries across nameservers.
DNS_TIMEOUT = 5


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
