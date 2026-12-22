#!/usr/bin/env python3
# ============================================================================
# PRE-FLIGHT DIAGNOSIS PIPELINE
# ============================================================================
# PURPOSE:
#   Pre-flight diagnosis of DNS resolution and TCP/TLS connectivity for a
#   target origin before attempting Chrome navigation. Detects each failure
#   mode independently so the caller can select the correct remediation:
#     * DNS failure -> use --host-resolver-rules or --proxy-server
#     * TCP/TLS failure -> use --proxy-server (proxy-side DNS + TCP)
#     * Opaque origin expected -> enable IndexedDB opaque-origin fallback
#
# REFERENCE:
#   Chromium net docs: https://chromium.googlesource.com/chromium/src/+/HEAD/net/dns/README.md
#   Chromium proxy docs: https://chromium.googlesource.com/chromium/src/+/HEAD/net/docs/proxy.md
#
# TECH:
#   Python 3.14 stdlib (socket, ssl, urllib.request, json).
#
# INPUTS:
#   target_url (str) — the URL to diagnose (e.g. "https://www.ucla.com").
#
# OUTPUTS:
#   diagnosis (dict) — per-stage results:
#     * dns: {ok, resolved_ip, error}
#     * tcp: {ok, port, error}
#     * tls: {ok, cert_subject, error}
#     * http: {ok, status, error}
#     * recommendation: ["use_host_resolver_rules", "use_proxy_server",
#                        "use_opaque_origin_fallback", "navigate_directly"]
# ============================================================================

from __future__ import annotations

import json
import socket
import ssl
import sys
import urllib.request
from typing import Any, Dict, List


def diagnose_dns(hostname: str) -> Dict[str, Any]:
    """Resolve hostname via Python's system resolver.

    Returns {ok, resolved_ip, error, error_type}.
    """
    result: Dict[str, Any] = {"hostname": hostname, "ok": False}
    try:
        infos = socket.getaddrinfo(hostname, 443, family=socket.AF_UNSPEC,
                                   type=socket.SOCK_STREAM)
        ips = [info[4][0] for info in infos]
        result["ok"] = True
        result["resolved_ips"] = ips
        result["resolved_ip"] = ips[0] if ips else None
    except socket.gaierror as exc:
        result["ok"] = False
        result["error"] = str(exc)
        result["error_type"] = "gaierror"
    except OSError as exc:
        result["ok"] = False
        result["error"] = str(exc)
        result["error_type"] = "OSError"
    return result


def diagnose_tcp(hostname: str, port: int = 443, timeout: float = 5.0
                 ) -> Dict[str, Any]:
    """Attempt a raw TCP connect to hostname:port.

    Returns {ok, port, error, error_type}.
    """
    result: Dict[str, Any] = {"hostname": hostname, "port": port, "ok": False}
    try:
        with socket.create_connection((hostname, port), timeout=timeout):
            result["ok"] = True
    except socket.timeout:
        result["ok"] = False
        result["error"] = f"connect timeout after {timeout}s"
        result["error_type"] = "timeout"
    except ConnectionRefusedError:
        result["ok"] = False
        result["error"] = "connection refused"
        result["error_type"] = "ConnectionRefusedError"
    except OSError as exc:
        result["ok"] = False
        result["error"] = str(exc)
        result["error_type"] = type(exc).__name__
    return result


def diagnose_tls(hostname: str, port: int = 443, timeout: float = 5.0
                 ) -> Dict[str, Any]:
    """Attempt a TLS handshake to hostname:port.

    Returns {ok, cert_subject, error, error_type}.
    """
    result: Dict[str, Any] = {"hostname": hostname, "port": port, "ok": False}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                result["ok"] = True
                if cert:
                    subject = cert.get("subject", ())
                    # subject is a tuple of tuples like ((('commonName', '...'),),)
                    cn = None
                    for rdn in subject:
                        for key, val in rdn:
                            if key == "commonName":
                                cn = val
                    result["cert_subject"] = cn
                    result["cert_issuer"] = cert.get("issuer")
                    result["cert_not_after"] = cert.get("notAfter")
    except ssl.SSLError as exc:
        result["ok"] = False
        result["error"] = str(exc)
        result["error_type"] = "SSLError"
    except socket.timeout:
        result["ok"] = False
        result["error"] = f"TLS timeout after {timeout}s"
        result["error_type"] = "timeout"
    except OSError as exc:
        result["ok"] = False
        result["error"] = str(exc)
        result["error_type"] = type(exc).__name__
    return result


def diagnose_http(url: str, timeout: float = 10.0) -> Dict[str, Any]:
    """Attempt an HTTP(S) GET to the URL.

    Returns {ok, status, error, error_type, final_url}.
    """
    result: Dict[str, Any] = {"url": url, "ok": False}
    try:
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            result["ok"] = True
            result["status"] = resp.status
            result["final_url"] = resp.geturl()
    except urllib.error.HTTPError as exc:
        result["ok"] = False
        result["error"] = f"HTTP {exc.code}"
        result["error_type"] = "HTTPError"
        result["status"] = exc.code
    except urllib.error.URLError as exc:
        result["ok"] = False
        result["error"] = str(exc.reason)
        result["error_type"] = "URLError"
    except Exception as exc:  # noqa: BLE001
        result["ok"] = False
        result["error"] = str(exc)
        result["error_type"] = type(exc).__name__
    return result


def recommend(dns: Dict[str, Any], tcp: Dict[str, Any],
              tls: Dict[str, Any], http: Dict[str, Any]) -> List[str]:
    """Produce remediation recommendations based on diagnosis results."""
    recs: List[str] = []

    if http["ok"]:
        recs.append("navigate_directly")
        return recs

    if not dns["ok"]:
        # DNS fails locally: try host-resolver-rules (if we know an IP) or
        # proxy-server (proxy-side DNS).
        recs.append("use_host_resolver_rules")
        recs.append("use_proxy_server")
    elif not tcp["ok"]:
        # DNS resolves but TCP fails: network isolation / firewall. Proxy may
        # help if proxy-side TCP works.
        recs.append("use_proxy_server")
    elif not tls["ok"]:
        # TCP works but TLS fails: certificate or protocol issue.
        recs.append("use_proxy_server")
    elif not http["ok"]:
        # TLS works but HTTP fails: application-level block.
        recs.append("use_proxy_server")

    # Opaque-origin fallback is always a safety net for IndexedDB access.
    recs.append("use_opaque_origin_fallback")
    return recs


def diagnose(url: str) -> Dict[str, Any]:
    """Run the full pre-flight diagnosis pipeline for a URL."""
    from urllib.parse import urlparse

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    scheme = parsed.scheme or "https"

    dns = diagnose_dns(hostname)
    tcp = diagnose_tcp(hostname, port)
    tls = diagnose_tls(hostname, port) if scheme == "https" else {
        "hostname": hostname, "port": port, "ok": True, "skipped": "http"}
    http = diagnose_http(url)

    recs = recommend(dns, tcp, tls, http)

    return {
        "url": url,
        "hostname": hostname,
        "port": port,
        "scheme": scheme,
        "dns": dns,
        "tcp": tcp,
        "tls": tls,
        "http": http,
        "recommendation": recs,
        "all_stages_ok": http["ok"],
    }


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python3 preflight_pipeline.py <url>", file=sys.stderr)
        return 2
    url = sys.argv[1]
    result = diagnose(url)
    print(json.dumps(result, indent=2, default=str))
    return 0 if result["all_stages_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
