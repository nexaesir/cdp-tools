import re

files = [
    "/home/felipe_arroyo/cdp_tools/cdp_110_isolated_world_shadow_dom_buster.py",
    "/home/felipe_arroyo/cdp_tools/cdp_111_isolated_world_worker_mediated_glance.py",
    "/home/felipe_arroyo/cdp_tools/cdp_112_isolated_world_event_listener_topology.py",
    "/home/felipe_arroyo/cdp_tools/cdp_113_isolated_world_heap_oracle.py",
    "/home/felipe_arroyo/cdp_tools/cdp_dom_bounty_surface.py",
]

for filepath in files:
    with open(filepath) as f:
        content = f.read()
    
    # Fix references to input_value, input_checked, is_clickable, mods
    content = content.replace("input_value.get(idx)", 'parsed["input_value"].get(idx)')
    content = content.replace("idx in input_checked", 'idx in parsed["input_checked"]')
    content = content.replace("idx in is_clickable", 'idx in parsed["is_clickable"]')
    content = content.replace("mods[", 'cfg["severity_modifiers"]["')
    
    with open(filepath, "w") as f:
        f.write(content)
    print(f"Fixed {filepath}")
PYEOF