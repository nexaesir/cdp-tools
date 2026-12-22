import json
import re
import os
from pathlib import Path

base_dir = "/home/felipe_arroyo/cdp_artifacts/bounty_earner_design_20261104"

# Load the network traffic capture
with open(f"{base_dir}/post_login/dashboard_network_capture.json") as f:
    data = json.load(f)

datadog_key = 'pubd9153ee35b864c8bbd1abc7889e1116c'

print("=" * 80)
print("BUG BOUNTY ATTACK-SURFACE CORRELATION REPORT")
print("=" * 80)
print()
print("Target: https://cloud.browser-use.com")
print("Date: 2026-11-05")
print("Pipeline: dom-bounty-surface (cdp-fleet tools 101-113)")
print()

# Find all Datadog API key occurrences
datadog_requests = [p for p in data['requests'] if datadog_key in p.get('url', '')]
print(f"=== DATADOG API KEY EXPOSURE ===")
print(f"API Key: {datadog_key}")
print(f"Requests containing key: {len(datadog_requests)}")
for r in datadog_requests:
    print(f"  {r['url'][:120]}...")
print()

# List all endpoints
print(f"=== ALL ENDPOINTS CONTACTED ({len(data['requests'])}) ===")
for p in data['requests']:
    print(f"  {p.get('method', 'GET')} {p['url']}")
print()

# List all domains
domains = set()
for p in data['requests']:
    url = p.get('url', '')
    if url:
        from urllib.parse import urlparse
        domains.add(urlparse(url).netloc)
print(f"=== DOMAINS CONTACTED ({len(domains)}) ===")
for d in sorted(domains):
    print(f"  {d}")
print()

# Group by category
auth_endpoints = [p for p in data['requests'] if 'stack-auth.com' in p.get('url', '')]
posthog_endpoints = [p for p in data['requests'] if 'posthog' in p.get('url', '')]
datadog_requests_list = [p for p in data['requests'] if 'datadoghq.com' in p.get('url', '')]
vercel_endpoints = [p for p in data['requests'] if 'vercel' in p.get('url', '')]
cloud_browser = [p for p in data['requests'] if 'cloud.browser-use.com' in p.get('url', '')]

print(f"\nStack Auth endpoints ({len(auth_endpoints)}):")
for p in auth_endpoints:
    print(f"  {p['method']} {p['url']}")
print()
print(f"PostHog endpoints ({len(posthog_endpoints)}):")
for p in posthog_endpoints:
    print(f"  {p['method']} {p['url']}")
print()
print(f"Datadog RUM requests ({len(datadog_requests_list)}):")
for p in datadog_requests_list:
    print(f"  {p['method']} {p['url'][:120]}...")
print()

print("=" * 80)
print("REMEDIATION RECOMMENDATIONS")
print("=" * 80)
print()
print("1. CRITICAL: Rotate Datadog API key immediately")
print(f"   Key: {datadog_key}")
print(f"   Found in: {len(datadog_requests)} network requests")
print(f"   Exposure: URL query parameter visible in browser DevTools, proxy logs, ISP logs")
print()
print("2. CRITICAL: Add Content-Security-Policy header to cloud.browser-use.com")
print("   - Prevents XSS attacks and data exfiltration")
    print("   - Prevents unauthorized script execution")
print()
print("3. HIGH: Audit Stack Auth session management")
print("   - Verify session fixation / logout-bypass protection")
print("   - Verify session cookies are HttpOnly, Secure, SameSite=Strict")
print()
print("4. MEDIUM: Audit PostHog feature flag exposure")
print("   - Ensure feature flags don't bypass access controls")
print()
print("5. LOW: DNS-resolve docs.cloud.browser-use.com")
print("   - Check for subdomain takeover risk")
print()
print("=" * 80)
print("END OF REPORT")
REPORT
python3 /home/felipe_arroyo/cdp_tools/correlate_findings.py
