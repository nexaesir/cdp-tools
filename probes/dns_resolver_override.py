#!/usr/bin/env python3
# ============================================================================
# DNS RESOLVER OVERRIDE HARNESS
# ============================================================================
# PURPOSE:
#   Override Chrome's DNS resolution for target hostnames using the
#   --host-resolver-rules Chrome command-line flag (Chromium MappedHostResolver).
#   This is the canonical mechanism documented in Chromium's net/dns/README.md
#   for remapping any request hostname to another hostname, an IP address, or a
#   NOTFOUND error.
#
# REFERENCE:
#   https://chromium.googlesource.com/chromium/src/+/HEAD/net/dns/README.md
#   "host-resolver-rules commandline flag... Allows remapping any request
#   hostname to another hostname, an IP address, or a NOTFOUND error."
#
# TECH:
#   Python 3.14 stdlib (socket, subprocess, json, re).
#
# INPUTS:
#   target_hostname (str) — the hostname to resolve (e.g. "www.ucla.com").
#   fallback_ip (str) — IP to map to when sandbox DNS fails (e.g. a reachable
#                       proxy or the host's own gateway).
#
# OUTPUTS:
#   host_resolver_rules (str) — Chrome --host-resolver-rules flag value.
#   resolved_ip (str or None) — the IP Python's resolver obtained, if any.
#
# INVOCATION:
#   python3 dns_resolver_override.py <hostname> [fallback_ip]
# ============================================================================

from __future__ import annotations

import json
import socket
import sys
from typing import Optional


def resolve_hostname(hostname: str) -> Optional[str]:
    """Attempt to resolve the hostname using Python's system resolver.

    Returns the first IPv4 address, or None if resolution fails.
    """
    try:
        infos = socket.getaddrinfo(hostname, 443, family=socket.AF_UNSPEC,
                                   type=socket.SOCK_STREAM)
        for info in infos:
            addr = info[4][0]
            # Prefer IPv4; skip link-local/IPv6-only for proxy targeting.
            if ":" not in addr:
                return addr
        # Fall back to first IPv6 if no IPv4.
        return infos[0][4][0]
    except (socket.gaierror, OSError):
        return None


def build_host_resolver_rules(hostname: str, ip: Optional[str]) -> str:
    """Build the --host-resolver-rules value for Chrome.

    Format (per Chromium HostMappingRules):
      MAP <hostname> <ip>   — remap hostname to IP literal
      MAP <hostname> NOTFOUND — force NXDOMAIN

    When ip is None (sandbox DNS could not resolve), we cannot fabricate a
    routable IP. We return an empty rule set and let the caller decide whether
    to use a proxy instead.
    """
    if ip is None:
        return ""
    # Escape IPv6 literals with brackets per HostMappingRules spec.
    if ":" in ip:
        target = f"[{ip}]"
    else:
        target = ip
    return f"MAP {hostname} {target}"


def build_chrome_args(hostname: str, ip: Optional[str],
                      extra_args: list) -> list:
    """Return Chrome CLI args with host-resolver-rules prepended.

    The rules must be passed before any navigation occurs; they apply to the
    entire browser process / network context.
    """
    rules = build_host_resolver_rules(hostname, ip)
    args = list(extra_args)
    if rules:
        args.insert(0, f"--host-resolver-rules={rules}")
    return args


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python3 dns_resolver_override.py <hostname> [fallback_ip]",
              file=sys.stderr)
        return 2
    hostname = sys.argv[1]
    fallback_ip = sys.argv[2] if len(sys.argv) > 2 else None

    resolved = resolve_hostname(hostname)
    rules = build_host_resolver_rules(hostname, resolved)

    result = {
        "hostname": hostname,
        "resolved_ip": resolved,
        "fallback_ip": fallback_ip,
        "host_resolver_rules": rules,
        "chrome_args": build_chrome_args(hostname, resolved, []),
        "dns_resolution_ok": resolved is not None,
    }
    print(json_dumps(result))
    return 0 if resolved is not None else 1


def json_dumps(obj) -> str:
    return json.dumps(obj, indent=2, default=str)


if __name__ == "__main__":
    sys.exit(main())
