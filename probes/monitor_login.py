import urllib.request, json, time, sys

def get_targets():
    data = json.loads(urllib.request.urlopen('http://127.0.0.1:9222/json', timeout=5).read())
    return [t for t in data if t.get('type') == 'page']

print("Monitoring for login on cloud.browser-use.com...")
print("Press Ctrl+C to stop monitoring.")

prev_urls = {}
while True:
    try:
        pages = get_targets()
        for p in pages:
            url = p.get('url', '')
            tid = p.get('id', '')[:8]
            if url != prev_urls.get(tid):
                if 'signin' not in url and 'cloud.browser-use.com' in url:
                    print(f"\n*** LOGIN DETECTED! Page {tid} navigated to: {url}")
                    print("Triggering post-login capture pipeline...")
                    with open('/tmp/login_detected', 'w') as f:
                        f.write(url)
                    sys.exit(0)
                elif url:
                    print(f"  Page {tid}: {url[:100]}")
                    prev_urls[tid] = url
    except Exception as e:
        print(f"Error: {e}")
    time.sleep(2)
