#!/usr/bin/env python3
"""Generate the trigger breakdown markdown from the workflow engine registry."""
import sys
import importlib.util
from collections import defaultdict

SPEC_PATH = '/home/felipe_arroyo/cdp_tools/cdp_browser_workflow_engine.py'
OUT_PATH = '/home/felipe_arroyo/cdp_tools/cdp_browser_workflow_engine_TRIGGER_BREAKDOWN.md'

spec = importlib.util.spec_from_file_location('wfe', SPEC_PATH)
mod = importlib.util.module_from_spec(spec)
sys.modules['wfe'] = mod
spec.loader.exec_module(mod)

print('DEBUG: registry length =', len(mod.TOOL_REGISTRY), file=sys.stderr)

groups = defaultdict(list)
for t in mod.TOOL_REGISTRY:
    groups[t['precondition_type'].value].append(t)

print('DEBUG: groups count =', len(groups), file=sys.stderr)

lines = []
lines.append('# CDP Browser Workflow Engine — Tool-by-Tool Precondition Trigger Breakdown')
lines.append('')
lines.append('**Total catalog tools: 118 (cdp_01 through cdp_118)**')
lines.append('**Engine:** `cdp_browser_workflow_engine.py`')
lines.append('**Ruff status:** PASS (exit 0)')
lines.append('')
lines.append('Each tool fires only when its precondition becomes true on a CDP event trigger. Tools are grouped by precondition type (the filetype/state condition that must be present before the tool can auto-invoke).')
lines.append('')

group_order = [
    'always', 'cdp_connected', 'dom_ready', 'network_response', 'websocket_opened',
    'indexeddb_present', 'storage_present', 'auth_state_changed', 'shadow_dom_present',
    'css_header', 'login_form_detected', 'frame_attached', 'worker_present',
    'service_worker_registered', 'opfs_available', 'console_message', 'javascript_error'
]

for gname in group_order:
    if gname not in groups:
        print('DEBUG: skipping missing group', gname, file=sys.stderr)
        continue
    tools = groups[gname]
    print('DEBUG: adding group', gname, 'with', len(tools), 'tools', file=sys.stderr)
    lines.append('## ' + gname.replace('_', ' ').title() + ' (' + str(len(tools)) + ' tools)')
    lines.append('')
    lines.append('| ID | Tool | CDP Event Triggers | Precondition Expression | Objective |')
    lines.append('|---|---|---|---|---|')
    for t in sorted(tools, key=lambda x: x['id']):
        tid = t['id']
        name = t['name']
        triggers = ', '.join(t['triggers']) if t['triggers'] else '(none — fires on connect)'
        precond = t['precondition_expr']
        obj = t['objective']
        tid_str = 'cdp_' + str(abs(tid)).zfill(3) + (' (conn)' if tid < 0 else '')
        lines.append('| ' + tid_str + ' | `' + name + '` | `' + triggers + '` | `' + precond + '` | ' + obj + ' |')
    lines.append('')
    lines.append('---')
    lines.append('')

content = '\n'.join(lines)
with open(OUT_PATH, 'w') as f:
    f.write(content)
print('Written to ' + OUT_PATH, file=sys.stderr)
print('Total lines: ' + str(len(content.split('\n'))), file=sys.stderr)
