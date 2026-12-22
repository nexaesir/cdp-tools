import json, re
from urllib.parse import urlparse

with open('/home/felipe_arroyo/cdp_artifacts/bounty_earner_design_20261104/post_login/dashboard_network_capture.json') as f:
    data = json.load(f)

datadog_key = 'pubd9153ee35b864c8bbd1abc7889e1116c'
datadog_requests = [p for p in data['requests'] if datadog_key in p.get('url', '')]

print('=== DATADOG API KEY EXPOSURE ===')
print(f'API Key: {datadog_key}')
print(f'Number of requests containing the key: {len(datadog_requests)}')
for r in datadog_requests:
    print(f'  {r["url"][:130]}...')

print()
print('=== ALL ENDPOINTS CONTACTED ===')
urls = sorted(set(p.get('url', '') for p in data['requests']))
for u in urls:
    print(f'  {u}')

print()
print('=== DOMAINS CONTACTED ===')
domains = set()
for p in data['requests']:
    url = p.get('url', '')
    if url:
        domains.add(urlparse(url).netloc)
for d in sorted(domains):
    print(f'  {d}')
