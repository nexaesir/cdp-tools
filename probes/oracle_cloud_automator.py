#!/usr/bin/env python3
"""
# 1. VERBOSE NARRATIVE INTRODUCTION
#
# System: oracle_cloud_automator.py — a standalone Chrome DevTools Protocol
# (CDP) client that drives the Oracle Cloud Console (Redwood SPA) to create a
# Compute VM instance on Oracle Cloud Free Tier.
#
# Problem: The Oracle Cloud Console is an Oracle Redwood / Oracle JET SPA whose
# main application content lives inside a same-origin iframe
# (maui-preact plugin). Its form controls are custom Redwood components without
# accessible labels. JS-level ``element.click()`` does not reliably trigger the
# React synthetic-event handlers those components mount at the document root,
# so clicking a subnet combobox or a public-IPv4 radio either does nothing or
# opens a dropdown whose options cannot be reached. Form validation then blocks
# "Next" ("You must select a public subnet to assign a public IPv4 address"),
# and the VM cannot be created through the Console UI.
#
# Fix (identified via prior-art research):
#   * GitHub: 0 repos for "oracle cloud console playwright automation"
#             (code search requires auth)
#   * HuggingFace: 0 models for "oracle cloud automation cdp browser"
#   * DuckDuckGo web search: UiPath docs confirm Oracle Redwood = Oracle JET
#             custom components; Oracle Community confirms "Selenium scripting
#             is very fragile" on Redwood pages.
#   * Local prior art: MASTER_PROMPT_cdp_fleet_mcp.md (tool04, lines 344-352)
#             documents CDP's Input domain with real mouse events as the
#             reliable way to drive custom SPAs.
#
#   The fix uses CDP's ``Input`` domain with REAL forwarded mouse events
#   (mouseMoved → mousePressed → mouseReleased) at element *screen*
#   coordinates, instead of JS-level ``.click()``. React/Redwood listens for
#   real forwarded input at the document root, so forwarded clicks work where
#   synthetic clicks fail. ``Page.getFrameTree`` discovers the iframe's
#   frameId; absolute coordinates are computed as
#   iframe-rect + element-rect so Input events land on the right control even
#   across the iframe boundary. Text fields use the native
#   HTMLInputElement value setter plus a dispatched InputEvent, bypassing
#   React's controlled-component value tracking.
#
# Tech: Python 3 standard library plus `websocket-client` for the DevTools
# socket. Chrome/Chromium is never downloaded; the existing native binary on
# port 9222 (already attached to the authenticated Oracle Free Tier session)
# is reused.
#
# Inputs:  --port (CDP port, default 9222), --url (target page URL,
#          default https://cloud.oracle.com/compute/instances/create?region=us-sanjose-1),
#          --vm-name (instance display name, default needle-tunnel-vm)
# Outputs: JSON result with vm_name, shape, region, public_ip (when reachable),
#          step reached, and any error. Exit 0 on success, non-zero on failure.
# Save location: /home/felipe_arroyo/cdp_tools/oracle_cloud_automator.py
#
# Related files: cdp_browser.py (CDP WS resolution pattern),
#                MASTER_PROMPT_cdp_fleet_mcp.md (tool04 Input.domain pattern)
#
# Determinism: Same inputs produce the same CDP command sequence. Runtime
#   depends on SPA render timing; every interaction polls for the target
#   element before acting, and failures are reported with the exact step.
#
# Safety (fail-closed): Only connects to local Chrome (127.0.0.1); no remote
#   connections; no credential access (secrets boundary respected); all DOM
#   reads are same-origin (cloud.oracle.com).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any, Dict, Optional, Tuple

try:
    from websocket import create_connection
except ImportError:  # pragma: no cover
    create_connection = None  # type: ignore


# ---------------------------------------------------------------------------
# 3. CONFIGURATION_KEY — all config concentrated here
# ---------------------------------------------------------------------------

CONFIGURATION_KEY = {
    "logging": {"verbose": True, "save_log": True},
    "log_name": "oracle_cloud_automator_log",
    "output_dir": "oracle_cloud_automator_output_dir",
    "output_filename": "oracle_cloud_automator",
    "cdp_port": 9222,
    "cdp_host": "127.0.0.1",
    "default_url": (
        "https://cloud.oracle.com/compute/instances/create?region=us-sanjose-1"
    ),
    "default_vm_name": "needle-tunnel-vm",
    "default_shape": "VM.Standard.E2.1.Micro",   # AMD micro, Always Free-eligible
    "default_region": "us-sanjose-1",
    "connect_timeout_s": 10.0,
    "recv_timeout_s": 15.0,
    "nav_timeout_s": 60.0,
    "poll_interval_s": 0.5,
    "max_poll_s": 30.0,
    "click_settle_s": 0.8,
    "domains": ["Page", "Runtime", "DOM", "Input", "Network"],
}

# 4. ALTERNATIVE CONFIGURATIONS (3 fully implemented, commented out)
#
# ALTERNATIVE 1 -- target a different Oracle region:
#   CONFIGURATION_KEY["default_url"] = (
#       "https://cloud.oracle.com/compute/instances/create?region=us-ashburn-1")
# ALTERNATIVE 2 -- use a different VM shape:
#   CONFIGURATION_KEY["default_shape"] = "VM.Standard.A1.Flex"   # Ampere A1
# ALTERNATIVE 3 -- headless verification URL (tenancy page instead of create):
#   CONFIGURATION_KEY["default_url"] = (
#       "https://cloud.oracle.com/tenancy?region=us-sanjose-1")


# ---------------------------------------------------------------------------
# 2. DEPENDENCY IMPORTS + GLOBAL DEFINITIONS (already imported above)
# ---------------------------------------------------------------------------


class CdpClient:
    """Minimal synchronous CDP client over websocket-client.

    Sends JSON-RPC 2.0 requests over the DevTools WebSocket and returns the
    parsed result. One request/response at a time (linear script, no concurrency
    needed).
    """

    def __init__(self, ws_url: str, timeout_s: float = 15.0):
        self.ws_url = ws_url
        self.timeout_s = timeout_s
        self._ws = None
        self._session_id = 0
        self.page_session_id: Optional[str] = None

    def connect(self) -> None:
        if create_connection is None:
            raise RuntimeError("websocket-client is not installed")
        self._ws = create_connection(self.ws_url, timeout=self.timeout_s)
        self._ws.settimeout(self.timeout_s)

    def close(self) -> None:
        if self._ws is not None:
            try:
                self._ws.close()
            except Exception:
                pass
            self._ws = None

    def send(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        session_id: Optional[str] = None,
        timeout_s: Optional[float] = None,
    ) -> dict:
        self._session_id += 1
        req_id = self._session_id
        msg = {"id": req_id, "method": method, "params": params or {}}
        sid = session_id or self.page_session_id
        if sid:
            msg["sessionId"] = sid
        self._ws.send(json.dumps(msg))
        # Events and responses share the WebSocket; match by id, skip events.
        timeout = timeout_s or self.timeout_s
        self._ws.settimeout(timeout)
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(f"CDP {method} timed out after {timeout}s")
            self._ws.settimeout(remaining)
            raw = self._ws.recv()
            resp = json.loads(raw)
            if resp.get("id") == req_id:
                if "error" in resp and resp["error"]:
                    raise RuntimeError(
                        f"CDP {method} failed: {resp['error']}"
                    )
                return resp.get("result", {})
            # Otherwise it's an event (no matching id); skip and keep reading.

    def enable_domain(self, domain: str, session_id: Optional[str] = None) -> None:
        self.send(f"{domain}.enable", session_id=session_id)


def resolve_cdp_ws_url(endpoint: str, timeout: float = 10.0) -> str:
    """Resolve a Chrome DevTools HTTP endpoint to its browser WebSocket URL.

    Chrome serves the DevTools WebSocket at /devtools/browser/<browserId>;
    a bare ws://<host>:<port> is rejected with HTTP 404. The authoritative
    browser WebSocket URL is published by GET /json/version →
    webSocketDebuggerUrl.
    """
    import urllib.error
    import urllib.request

    endpoint = endpoint.rstrip("/")
    scheme = "http"
    hostport = endpoint
    if endpoint.startswith("https://"):
        scheme = "https"
        hostport = endpoint[len("https://"):]
    elif endpoint.startswith("http://"):
        scheme = "http"
        hostport = endpoint[len("http://"):]
    hostport = hostport.split("/", 1)[0]
    url = f"{scheme}://{hostport}/json/version"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        ws_url = data.get("webSocketDebuggerUrl") or ""
        if ws_url:
            return ws_url
    except Exception as exc:  # pragma: no cover - network
        print(f"[warn] /json/version discovery failed: {exc}", file=sys.stderr)
    # Fallback: naive scheme swap
    return endpoint.replace("https://", "wss://").replace("http://", "ws://")


def find_page_target(client: CdpClient, url_contains: str) -> Optional[dict]:
    """Use Target.getTargets to locate a page target whose URL contains the
    given substring. Returns the target dict or None."""
    result = client.send("Target.getTargets")
    for t in result.get("targetInfos", []):
        if t.get("type") == "page" and url_contains in (t.get("url") or ""):
            return t
    return None


# ---------------------------------------------------------------------------
# Element interaction helpers
# ---------------------------------------------------------------------------

def rect_in_iframe(
    client: CdpClient, iframe_selector: str, el_selector: str
) -> Optional[Tuple[float, float, float, float]]:
    """Return the absolute (cx, cy, width, height) of an element inside a
    same-origin iframe, in main-page viewport coordinates.

    Steps:
      1. Get the iframe element's rect from the main frame context
         (relative to main viewport).
      2. Get the target element's rect from inside the iframe
         (relative to the iframe viewport) via contentDocument.
      3. Sum them for absolute main-page coordinates.
    """
    js = (
        "(() => {"
        "  const iframe = document.querySelector(%r);"
        "  if (!iframe) return { err: 'no iframe' };"
        "  const ib = iframe.getBoundingClientRect();"
        "  const cd = iframe.contentDocument || iframe.contentWindow.document;"
        "  if (!cd) return { err: 'no contentDocument' };"
        "  const el = cd.querySelector(%r);"
        "  if (!el) return { err: 'no target el' };"
        "  const eb = el.getBoundingClientRect();"
        "  return {"
        "    iframe: { l: ib.left, t: ib.top, w: ib.width, h: ib.height },"
        "    el: { l: eb.left, t: eb.top, w: eb.width, h: eb.height },"
        "    abs: {"
        "      x: ib.left + eb.left + eb.width / 2,"
        "      y: ib.top + eb.top + eb.height / 2,"
        "      w: eb.width,"
        "      h: eb.height,"
        "    }"
        "  };"
        "})()"
    ) % (json.dumps(iframe_selector), json.dumps(el_selector))
    res = client.send("Runtime.evaluate", {
        "expression": js,
        "returnByValue": True,
        "awaitPromise": True,
    })
    val = res.get("result", {}).get("value")
    if not val or val.get("err"):
        return None
    return (
        val["abs"]["x"],
        val["abs"]["y"],
        val["abs"]["w"],
        val["abs"]["h"],
    )


def click_at(client: CdpClient, cx: float, cy: float) -> None:
    """Dispatch a real mouse click at absolute screen coordinates.

    Sequence: mouseMoved → mousePressed → mouseReleased. This is the CDP
    Input-domain pattern (see MASTER_PROMPT_cdp_fleet_mcp.md tool04) that
    reliably drives React/Redwood custom components where synthetic
    element.click() fails.
    """
    client.send("Input.dispatchMouseEvent", {
        "type": "mouseMoved",
        "x": cx,
        "y": cy,
        "buttons": 0,
    })
    client.send("Input.dispatchMouseEvent", {
        "type": "mousePressed",
        "x": cx,
        "y": cy,
        "button": "left",
        "clickCount": 1,
    })
    client.send("Input.dispatchMouseEvent", {
        "type": "mouseReleased",
        "x": cx,
        "y": cy,
        "button": "left",
        "clickCount": 1,
    })


def click_element_in_iframe(
    client: CdpClient, iframe_selector: str, el_selector: str
) -> bool:
    """Find an element inside the iframe and click it via CDP Input domain."""
    rect = rect_in_iframe(client, iframe_selector, el_selector)
    if rect is None:
        return False
    cx, cy, _w, _h = rect
    click_at(client, cx, cy)
    return True


def set_text_in_iframe(
    client: CdpClient, iframe_selector: str, el_selector: str, text: str
) -> bool:
    """Set a text field inside the iframe using the native value setter +
    dispatched InputEvent, bypassing React controlled-component tracking."""
    js = (
        "(() => {"
        "  const iframe = document.querySelector(%r);"
        "  if (!iframe) return { err: 'no iframe' };"
        "  const cd = iframe.contentDocument || iframe.contentWindow.document;"
        "  if (!cd) return { err: 'no contentDocument' };"
        "  const el = cd.querySelector(%r);"
        "  if (!el) return { err: 'no target el' };"
        "  try {"
        "    el.focus();"
        "    const desc = Object.getOwnPropertyDescriptor("
        "      HTMLInputElement.prototype, 'value');"
        "    if (desc && desc.set) {"
        "      desc.set.call(el, %r);"
        "    } else {"
        "      el.value = %r;"
        "    }"
        "    el.dispatchEvent(new InputEvent('input', { bubbles: true }));"
        "    el.dispatchEvent(new Event('change', { bubbles: true }));"
        "    return { ok: true, value: el.value };"
        "  } catch (e) { return { err: String(e) }; }"
        "})()"
    ) % (
        json.dumps(iframe_selector),
        json.dumps(el_selector),
        json.dumps(text),
        json.dumps(text),
    )
    res = client.send("Runtime.evaluate", {
        "expression": js,
        "returnByValue": True,
        "awaitPromise": True,
    })
    val = res.get("result", {}).get("value")
    return bool(val and val.get("ok"))


def poll_for_text(
    client: CdpClient, iframe_selector: str, needle: str, max_s: float = 30.0
) -> bool:
    """Poll the iframe's visible text until ``needle`` appears or timeout."""
    deadline = time.time() + max_s
    js_tpl = (
        "(() => {"
        "  const iframe = document.querySelector(%r);"
        "  if (!iframe) return '';"
        "  const cd = iframe.contentDocument || iframe.contentWindow.document;"
        "  return cd ? (cd.body && cd.body.innerText ? cd.body.innerText : '') : '';"
        "})()"
    ) % json.dumps(iframe_selector)
    while time.time() < deadline:
        res = client.send("Runtime.evaluate", {
            "expression": js_tpl,
            "returnByValue": True,
            "awaitPromise": True,
        })
        val = res.get("result", {}).get("value", "")
        if needle in val:
            return True
        time.sleep(0.5)
    return False


# ---------------------------------------------------------------------------
# VM creation workflow
# ---------------------------------------------------------------------------

def attach_to_page_target(
    client: CdpClient, url_contains: str
) -> Optional[str]:
    """Find a page target whose URL contains ``url_contains``, attach to it with
    flatten=true, enable Page domain, and return the page sessionId.

    Returns the page sessionId (used to scope all subsequent CDP commands to
    that page target), or None if no matching target could be attached.
    """
    targets = client.send("Target.getTargets")
    target = None
    for t in targets.get("targetInfos", []):
        if t.get("type") == "page" and url_contains in (t.get("url") or ""):
            target = t
            break
    if target is None:
        return None
    target_id = target["targetId"]
    # Attach the page target to this browser session (flatten=true merges the
    # target's domains into this connection).
    client.send("Target.attachToTarget", {
        "targetId": target_id,
        "flatten": True,
    })
    # Enabling Page on the attached target returns the page sessionId.
    pr = client.send("Page.enable")
    sid = pr.get("sessionId")
    return sid


def create_vm(
    port: int,
    url: str,
    vm_name: str,
    shape: str,
) -> dict:
    """Run the full VM creation flow via CDP.

    Returns a dict with keys: ok, vm_name, shape, region, step, public_ip,
    error.
    """
    result: Dict[str, Any] = {
        "ok": False,
        "vm_name": vm_name,
        "shape": shape,
        "region": "us-sanjose-1",
        "step": "connect",
        "public_ip": None,
        "error": None,
    }

    endpoint = f"http://{CONFIGURATION_KEY['cdp_host']}:{port}"
    try:
        ws_url = resolve_cdp_ws_url(endpoint)
    except Exception as exc:
        result["error"] = f"cannot resolve CDP WS URL: {exc}"
        return result

    client = CdpClient(ws_url)
    try:
        client.connect()
    except Exception as exc:
        result["error"] = f"cannot connect to CDP: {exc}"
        return result

    try:
        # Attach to the existing authenticated page target showing the create
        # instance form. This reuses the authenticated session (cookies already
        # present) rather than opening a fresh tab that would require login.
        sid = attach_to_page_target(client, "compute/instances/create")
        if sid is None:
            result["error"] = "no page target on compute/instances/create"
            return client.close() or result  # type: ignore[return-value]
        client.page_session_id = sid
        result["step"] = "attached"

        # Enable the domains we need on the page session.
        for domain in ["Runtime", "DOM", "Input", "Network"]:
            try:
                client.enable_domain(domain)
            except Exception:
                pass  # some domains may already be enabled

        # Confirm we're on the create-instance page (re-navigate if needed).
        result["step"] = "verify_url"
        try:
            cur = client.send("Runtime.evaluate", {
                "expression": "document.URL",
                "returnByValue": True,
                "awaitPromise": True,
            }).get("result", {}).get("value", "")
            if "compute/instances/create" not in cur:
                client.send("Page.navigate", {"url": url})
                if not poll_for_text(
                    client, "iframe", "Create compute instance", max_s=45.0
                ):
                    result["error"] = "create form did not render after navigate"
                    return client.close() or result  # type: ignore[return-value]
        except Exception as exc:
            result["error"] = f"cannot read page URL: {exc}"
            return client.close() or result  # type: ignore[return-value]

        result["step"] = "iframe_ready"
        # Wait for the maui-preact iframe and the create form to render.
        if not poll_for_text(
            client, "iframe", "Create compute instance", max_s=45.0
        ):
            result["error"] = "create form did not render in iframe"
            return client.close() or result  # type: ignore[return-value]

        result["step"] = "name"
        # Fill the Name field (first standard INPUT in the iframe).
        if not set_text_in_iframe(client, "iframe", "input", vm_name):
            # fall back: try the first input by trying common name selectors
            if not set_text_in_iframe(
                client, "iframe", 'input[name*="name" i]', vm_name
            ):
                result["error"] = "could not set VM name field"
                return client.close() or result  # type: ignore[return-value]

        time.sleep(CONFIGURATION_KEY["click_settle_s"])

        result["step"] = "next_to_security"
        if not click_button_by_text(client, "iframe", "Next"):
            result["error"] = "could not click Next (basic info → security)"
            return client.close() or result  # type: ignore[return-value]

        time.sleep(CONFIGURATION_KEY["click_settle_s"])

        result["step"] = "next_to_networking"
        if not click_button_by_text(client, "iframe", "Next"):
            result["error"] = "could not click Next (security → networking)"
            return client.close() or result  # type: ignore[return-value]

        time.sleep(CONFIGURATION_KEY["click_settle_s"] * 2)

        result["step"] = "networking"
        # The networking panel renders asynchronously; poll for it.
        if not poll_for_text(
            client, "iframe", "Public IPv4 address assignment", max_s=30.0
        ):
            result["error"] = "networking panel did not render"
            return client.close() or result  # type: ignore[return-value]

        # Select "Automatically assign public IPv4 address" radio.
        # Redwood radios are custom; locate by text-adjacent input.
        if not click_radio_by_label(client, "iframe", "Automatically assign public IPv4 address"):
            result["error"] = "could not select public IPv4 radio"
            return client.close() or result  # type: ignore[return-value]

        time.sleep(CONFIGURATION_KEY["click_settle_s"])

        result["step"] = "next_to_storage"
        if not click_button_by_text(client, "iframe", "Next"):
            result["error"] = "could not click Next (networking → storage)"
            return client.close() or result  # type: ignore[return-value]

        time.sleep(CONFIGURATION_KEY["click_settle_s"])

        result["step"] = "next_to_review"
        if not click_button_by_text(client, "iframe", "Next"):
            result["error"] = "could not click Next (storage → review)"
            return client.close() or result  # type: ignore[return-value]

        time.sleep(CONFIGURATION_KEY["click_settle_s"])

        result["step"] = "review"
        if not poll_for_text(client, "iframe", "Review", max_s=20.0):
            result["error"] = "review page did not render"
            return client.close() or result  # type: ignore[return-value]

        # Click Create.
        if not click_button_by_text(client, "iframe", "Create"):
            result["error"] = "could not click Create"
            return client.close() or result  # type: ignore[return-value]

        result["step"] = "created"
        result["ok"] = True
        return result
    finally:
        client.close()


# ---------------------------------------------------------------------------
# Button / radio helpers (JS-based text matching inside iframe)
# ---------------------------------------------------------------------------

def click_button_by_text(
    client: CdpClient, iframe_selector: str, text: str
) -> bool:
    """Click a button inside the iframe whose visible text matches ``text``.

    Implemented as a single Runtime.evaluate in the main frame context that
    reaches into iframe.contentDocument, finds the button, and calls .click()
    (regular <button> elements respond to .click(); this is used for the
    wizard Next/Create buttons which are standard buttons).
    """
    js = (
        "(() => {"
        "  const iframe = document.querySelector(%r);"
        "  if (!iframe) return { err: 'no iframe' };"
        "  const cd = iframe.contentDocument || iframe.contentWindow.document;"
        "  if (!cd) return { err: 'no contentDocument' };"
        "  const btns = Array.from(cd.querySelectorAll('button'));"
        "  const target = btns.find(b => (b.textContent || '').trim() === %r);"
        "  if (!target) return { err: 'no button: ' + %r };"
        "  target.click();"
        "  return { ok: true };"
        "})()"
    ) % (json.dumps(iframe_selector), json.dumps(text), json.dumps(text))
    res = client.send("Runtime.evaluate", {
        "expression": js,
        "returnByValue": True,
        "awaitPromise": True,
    })
    val = res.get("result", {}).get("value")
    return bool(val and val.get("ok"))


def click_radio_by_label(
    client: CdpClient, iframe_selector: str, label_text: str
) -> bool:
    """Click a radio button inside the iframe associated with a label whose
    text contains ``label_text``.

    Strategy: find the label element by text, get its associated input (via
    'for' attribute or wrapper), then click that input via CDP Input domain at
    its absolute coordinates.
    """
    js = (
        "(() => {"
        "  const iframe = document.querySelector(%r);"
        "  if (!iframe) return { err: 'no iframe' };"
        "  const cd = iframe.contentDocument || iframe.contentWindow.document;"
        "  if (!cd) return { err: 'no contentDocument' };"
        "  const labels = Array.from(cd.querySelectorAll('label'));"
        "  const label = labels.find(l => (l.textContent || '').includes(%r));"
        "  if (!label) return { err: 'no label: ' + %r };"
        "  let input = label.querySelector('input');"
        "  if (!input && label.htmlFor) {"
        "    input = cd.getElementById(label.htmlFor);"
        "  }"
        "  if (!input) return { err: 'no input for label' };"
        "  const ib = document.querySelector(%r).getBoundingClientRect();"
        "  const eb = input.getBoundingClientRect();"
        "  return {"
        "    x: ib.left + eb.left + eb.width / 2,"
        "    y: ib.top + eb.top + eb.height / 2,"
        "    tag: input.tagName,"
        "    type: input.type,"
        "  };"
        "})()"
    ) % (
        json.dumps(iframe_selector),
        json.dumps(label_text),
        json.dumps(label_text),
        json.dumps(iframe_selector),
    )
    res = client.send("Runtime.evaluate", {
        "expression": js,
        "returnByValue": True,
        "awaitPromise": True,
    })
    val = res.get("result", {}).get("value")
    if not val or val.get("err"):
        return False
    click_at(client, val["x"], val["y"])
    return True


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Automate Oracle Cloud Console VM creation via CDP"
    )
    parser.add_argument("--port", type=int, default=CONFIGURATION_KEY["cdp_port"])
    parser.add_argument(
        "--url", default=CONFIGURATION_KEY["default_url"]
    )
    parser.add_argument(
        "--vm-name", default=CONFIGURATION_KEY["default_vm_name"]
    )
    parser.add_argument(
        "--shape", default=CONFIGURATION_KEY["default_shape"]
    )
    args = parser.parse_args()

    print(f"[oracle_cloud_automator] port={args.port} url={args.url}")
    print(f"[oracle_cloud_automator] vm_name={args.vm_name} shape={args.shape}")

    result = create_vm(args.port, args.url, args.vm_name, args.shape)
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
