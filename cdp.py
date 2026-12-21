"""Minimal raw CDP client: HTTP /json plus a hand-written WebSocket client.

No Puppeteer, no Playwright, no third-party packages. It launches headless
Chromium if the debugging port is not already open.
"""

from __future__ import annotations

import base64
import json
import os
import shlex
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

DEFAULT_PORT = int(os.environ.get("INTENT_ROUTER_CDP_PORT", "9222"))
BASE = f"http://127.0.0.1:{DEFAULT_PORT}"


class CDPError(RuntimeError):
    pass


class WebSocket:
    def __init__(self, url: str, timeout: float = 15.0):
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or "127.0.0.1"
        port = parts.port or 80
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        self.sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise CDPError("websocket handshake closed")
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise CDPError("websocket handshake failed: " + head.decode("utf-8", "replace")[:120])
        self.buf = bytearray(rest)

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise CDPError("websocket closed")
            self.buf += chunk
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        header = bytearray([0x80 | opcode])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header += struct.pack("!H", length)
        else:
            header.append(0x80 | 127)
            header += struct.pack("!Q", length)
        mask = os.urandom(4)
        header += mask
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_text(self) -> str:
        parts = b""
        while True:
            b0, b1 = self._read_exact(2)
            fin = bool(b0 & 0x80)
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            length = b1 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else None
            payload = self._read_exact(length)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x9:  # ping
                self._send_frame(0xA, payload)
                continue
            if opcode == 0x8:  # close
                raise CDPError("websocket closed by peer")
            if opcode in (0x1, 0x2, 0x0):
                parts += payload
                if fin:
                    return parts.decode("utf-8", "replace")

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


def _http(path: str, method: str = "GET", timeout: float = 5.0) -> bytes:
    req = urllib.request.Request(BASE + path, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _chromium_command() -> list[str]:
    custom = os.environ.get("INTENT_ROUTER_CHROMIUM_CMD")
    flags = [
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--remote-debugging-address=127.0.0.1",
        f"--remote-debugging-port={DEFAULT_PORT}",
        "--user-data-dir=/tmp/intent_router_chrome",
    ]
    if custom:
        return shlex.split(custom) + flags
    direct = os.environ.get("CHROMIUM_BIN") or shutil.which("chromium") or shutil.which("chromium-browser")
    if direct:
        return [direct] + flags
    proot = shutil.which("proot-distro")
    if proot:
        return [proot, "login", "debian", "--", "/usr/bin/chromium"] + flags
    raise CDPError("no Chromium binary found; set CHROMIUM_BIN or INTENT_ROUTER_CHROMIUM_CMD")


def ensure_browser(timeout: float = 20.0) -> None:
    try:
        _http("/json/version", timeout=2)
        return
    except Exception:
        pass
    cmd = _chromium_command()
    log_path = os.path.join(tempfile.gettempdir(), "intent_router_chrome.log")
    log = open(log_path, "ab")
    subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=log,
        start_new_session=True,
        close_fds=True,
    )
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(0.7)
        try:
            _http("/json/version", timeout=2)
            return
        except Exception:
            continue
    raise CDPError(f"headless Chromium did not open port {DEFAULT_PORT} in {int(timeout)}s")


def open_url(url: str, timeout: float = 15.0) -> dict:
    ensure_browser()
    quoted = urllib.parse.quote(url, safe=":/?=&%#")
    try:
        raw = _http("/json/new?" + quoted, method="PUT", timeout=5)
    except Exception:
        raw = _http("/json/new?" + quoted, method="GET", timeout=5)
    target = json.loads(raw.decode("utf-8"))
    target_id = target.get("id")
    ws_url = target.get("webSocketDebuggerUrl")
    if not ws_url:
        raise CDPError("no webSocketDebuggerUrl from /json/new")
    ws = WebSocket(ws_url, timeout=timeout)
    msg_id = 0

    def call(method: str, params: dict | None = None) -> dict:
        nonlocal msg_id
        msg_id += 1
        want = msg_id
        ws.send_text(json.dumps({"id": want, "method": method, "params": params or {}}))
        while True:
            msg = json.loads(ws.recv_text())
            if msg.get("id") == want:
                return msg

    try:
        call("Page.enable")
        call("Page.navigate", {"url": url})
        deadline = time.time() + timeout
        value = None
        while time.time() < deadline:
            msg = call(
                "Runtime.evaluate",
                {"expression": "JSON.stringify({title: document.title, url: location.href, ready: document.readyState})", "returnByValue": True},
            )
            res = (msg.get("result") or {}).get("result") or {}
            raw_val = res.get("value")
            if raw_val:
                value = json.loads(raw_val)
                if value.get("ready") == "complete" and value.get("url") not in ("", "about:blank"):
                    break
            time.sleep(0.25)
    finally:
        ws.close()
        if target_id:
            try:
                _http(f"/json/close/{target_id}", timeout=2)
            except Exception:
                pass
    if not value:
        raise CDPError("page did not report a title before timeout")
    return {"ok": True, "title": value.get("title", ""), "url": value.get("url", url), "target": target_id}
