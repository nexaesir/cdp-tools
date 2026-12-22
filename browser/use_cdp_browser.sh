#!/usr/bin/env bash
set -euo pipefail

# ----------------------------------------------------------------------
# use_cdp_browser.sh – tiny wrapper around stacked_cdp_browser.py
# ----------------------------------------------------------------------
CDP_BROWSER="/home/felipe_arroyo/cdp_tools/stacked_cdp_browser.py"
DEFAULT_PORT=9220

if [[ ! -f "$CDP_BROWSER" ]]; then
    echo "❌  CDP browser not found at expected location: $CDP_BROWSER"
    exit 1
fi

echo "🔎  Listing OS‑native capabilities..."
list_output=$("$CDP_BROWSER" --list-capabilities)
echo "$list_output" | python3 -m json.tool >/dev/null
echo "✅  Capability list retrieved"

echo ""
echo "🚀  invoking capability \"os_system_info\"..."
invoke_output=$("$CDP_BROWSER" --call os_system_info --args '{}')
echo "$invoke_output" | python3 -m json.tool

echo ""
echo "🔁  demo: invoking \"os_uuid\" with count=2"
uuid_output=$("$CDP_BROWSER" --call os_uuid --args '{"count":2}')
echo "$uuid_output" | python3 -m json.tool

echo ""
echo "🎉  Finished. The script used the raw CDP browser at $CDP_BROWSER"
echo "       and exercised two of the 30+ OS‑native capabilities."
echo "       You can replace the calls with any other name from"
echo "       the list printed by --list-capabilities."