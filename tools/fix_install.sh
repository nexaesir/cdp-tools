#!/usr/bin/env bash
set -euo pipefail

WORKDIR="${HOME}/cdp_tools/custom_octop_browser"
mkdir -p "$WORKDIR"
cd "$WORKDIR"

# -------------------------------------------------
# If the 'src' directory already exists, either
#   • delete it so we can clone fresh, OR
#   • just pull the latest changes if you already have a clone.
# -------------------------------------------------
if [ -d "src" ]; then
    # Uncomment the line you prefer:
    # rm -rf src                # delete and start from scratch
    # git -C src pull           # update an existing clone
    rm -rf src                # <-- use this if you want a clean slate
fi

git clone --depth 1 https://github.com/TencentCloud/octop-browser.git src
cd src
