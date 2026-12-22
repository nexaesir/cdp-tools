# Fix cdp_104_isolated_world_session_hijack_detector.py
with open('/home/felipe_arroyo/cdp_tools/cdp_104_isolated_world_session_hijack_detector.py', 'r') as f:
    content = f.read()

# Remove unused 'import websockets' at top level (it's imported inside the function)
content = content.replace('import websockets\n', '')

# Add 'import asyncio' after 'import sys'
content = content.replace('import sys\n', 'import sys\nimport asyncio\n')

with open('/home/felipe_arroyo/cdp_tools/cdp_104_isolated_world_session_hijack_detector.py', 'w') as f:
    f.write(content)

print('Fixed cdp_104')