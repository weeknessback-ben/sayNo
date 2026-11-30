"""OpenAI-compatible masking proxy.

    client (OpenHands, any OpenAI SDK)  --real values-->  sayNo proxy  --tokens only-->  upstream LLM
                                        <--real values--              <--tokens--------

Requests: every string inside ``messages`` (system, user, assistant, tool output,
earlier tool-call arguments) is masked, then the whole outgoing payload is
verified. Any remaining finding blocks the request (fail-closed) and nothing is
sent upstream. Image parts are blocked unless the policy allows them.

Responses: message content, reasoning text and tool-call arguments are
unmasked, so the client executes tools with real values while the model only
ever sees tokens. ``stream: true`` is served by requesting a non-streamed
completion upstream and replaying it as a single SSE chunk sequence.

Only ``POST .../chat/completions`` and ``GET .../models`` are forwarded. Every
other route is refused so nothing can bypass masking.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .engine import Masker

SKIP_KEYS = frozenset({"role", "type", "tool_call_id", "id", "name", "index", "cache_control"})
IMAGE_TYPES = frozenset({"image_url", "input_image", "image"})


class Blocked(Exception):
    def __init__(self, status: int, message: str, detail: dict | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.detail = detail or {}


class Audit:
    def __init__(self, path: Path | None):
        self.path = path
        self._lock = threading.Lock()

    def write(self, **event) -> None:
        if not self.path:
            return
        event["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        with self._lock, open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")


def _walk(obj, fn, key=None):
    """Apply fn to every string value, skipping protocol keys."""
    if isinstance(obj, str):
        return obj if key in SKIP_KEYS else fn(obj)
    if isinstance(obj, list):
        return [_walk(v, fn, key) for v in obj]
    if isinstance(obj, dict):
        return {k: _walk(v, fn, k) for k, v in obj.items()}
    return obj


def _has_image(messages) -> bool:
    for msg in messages or []:
        content = msg.get("content") if isinstance(msg, dict) else None
        if isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and part.get("type") in IMAGE_TYPES:
                    return True
    return False


class MaskingCore:
    """Request/response transformation, independent of HTTP (testable)."""

    def __init__(self, masker: Masker, images: str = "block"):
        self.masker = masker
        self.images = images
        self._lock = threading.RLock()

    def mask_request(self, payload: dict) -> tuple[dict, Counter]:
        if not isinstance(payload.get("messages"), list):
            raise Blocked(400, "sayNo: request has no messages array")
        if self.images == "block" and _has_image(payload["messages"]):
            raise Blocked(400, "sayNo: image content is blocked by policy (images cannot be masked). "
                               "Redact images locally first or set policy.images = \"allow\".")
        counts: Counter = Counter()

        def fn(s: str) -> str:
            with self._lock:
                r = self.masker.mask(s)
            counts.update(r.counts)
            return r.text

        out = dict(payload)
        out["messages"] = _walk(payload["messages"], fn)
        for key in ("prompt", "input", "instructions", "system"):
            if key in out:
                out[key] = _walk(out[key], fn)

        findings: list[dict] = []

        def check(s: str) -> str:
            with self._lock:
                findings.extend(self.masker.verify(s))
            return s

        _walk(out["messages"], check)
        for key in ("prompt", "input", "instructions", "system"):
            if key in out:
                _walk(out[key], check)
        if findings:
            kinds = Counter(f["kind"] for f in findings)
            raise Blocked(403, "sayNo: blocked, sensitive content would leak after masking "
                               f"({', '.join(f'{k}×{n}' for k, n in kinds.items())}). Nothing was sent.",
                          {"findings": findings[:20]})
        return out, counts

    def _unmask(self, s: str) -> str:
        with self._lock:
            return self.masker.unmask(s)

    def _unmask_args(self, args: str) -> str:
        try:
            parsed = json.loads(args)
        except (TypeError, ValueError):
            return self._unmask(args)
        return json.dumps(_walk(parsed, self._unmask), ensure_ascii=False)

    def unmask_message(self, msg: dict) -> dict:
        msg = dict(msg)
        for key in ("content", "reasoning_content", "reasoning", "refusal"):
            if isinstance(msg.get(key), str):
                msg[key] = self._unmask(msg[key])
            elif isinstance(msg.get(key), list):
                msg[key] = _walk(msg[key], self._unmask)
        if isinstance(msg.get("tool_calls"), list):
            calls = []
            for call in msg["tool_calls"]:
                call = dict(call)
                fn = dict(call.get("function") or {})
                if isinstance(fn.get("arguments"), str):
                    fn["arguments"] = self._unmask_args(fn["arguments"])
                call["function"] = fn
                calls.append(call)
            msg["tool_calls"] = calls
        if isinstance(msg.get("function_call"), dict):
            fc = dict(msg["function_call"])
            if isinstance(fc.get("arguments"), str):
                fc["arguments"] = self._unmask_args(fc["arguments"])
            msg["function_call"] = fc
        return msg

    def unmask_response(self, body: dict) -> dict:
        body = dict(body)
        choices = []
        for ch in body.get("choices") or []:
            ch = dict(ch)
            if isinstance(ch.get("message"), dict):
                ch["message"] = self.unmask_message(ch["message"])
            if isinstance(ch.get("text"), str):
                ch["text"] = self._unmask(ch["text"])
            choices.append(ch)
        if "choices" in body:
            body["choices"] = choices
        return body


def _sse_from_completion(body: dict) -> bytes:
    """Replay a full chat.completion as an OpenAI-style SSE stream."""
    base = {k: body.get(k) for k in ("id", "created", "model", "system_fingerprint") if k in body}
    base["object"] = "chat.completion.chunk"
    events = []
    for ch in body.get("choices") or []:
        msg = ch.get("message") or {}
        delta = {"role": msg.get("role", "assistant")}
        for key in ("content", "reasoning_content"):
            if msg.get(key) is not None:
                delta[key] = msg[key]
        if msg.get("tool_calls"):
            delta["tool_calls"] = [dict(tc, index=i) for i, tc in enumerate(msg["tool_calls"])]
        events.append(dict(base, choices=[{"index": ch.get("index", 0), "delta": delta, "finish_reason": None}]))
        last = dict(base, choices=[{"index": ch.get("index", 0), "delta": {}, "finish_reason": ch.get("finish_reason")}])
        if body.get("usage"):
            last["usage"] = body["usage"]
        events.append(last)
    out = b"".join(b"data: " + json.dumps(e, ensure_ascii=False).encode("utf-8") + b"\n\n" for e in events)
    return out + b"data: [DONE]\n\n"


def make_handler(core: MaskingCore, upstream: str, audit: Audit, timeout: float = 600.0):
    upstream = upstream.rstrip("/")

    class Handler(BaseHTTPRequestHandler):
        server_version = "sayNo/0.1"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # keep stdout quiet; audit log has the facts
            pass

        def _send(self, status: int, body: bytes, ctype: str = "application/json"):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, message: str, detail: dict | None = None):
            payload = {"error": {"message": message, "type": "sayno_blocked", "code": status}}
            if detail:
                payload["error"]["detail"] = detail
            self._send(status, json.dumps(payload).encode("utf-8"))

        def _route(self) -> str | None:
            path = self.path.split("?", 1)[0].rstrip("/")
            for suffix in ("/chat/completions", "/models"):
                if path.endswith(suffix):
                    return suffix
            return None

        def _upstream_headers(self) -> dict:
            headers = {"Content-Type": "application/json", "Accept": "application/json"}
            for h in ("Authorization", "api-key", "x-api-key", "OpenAI-Organization", "OpenAI-Project"):
                if self.headers.get(h):
                    headers[h] = self.headers[h]
            return headers

        def do_GET(self):
            if self._route() != "/models":
                return self._error(404, "sayNo: route not proxied")
            req = urllib.request.Request(upstream + "/models", headers=self._upstream_headers())
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    return self._send(resp.status, resp.read())
            except urllib.error.HTTPError as e:
                return self._send(e.code, e.read())
            except Exception as e:  # noqa: BLE001
                return self._error(502, f"sayNo: upstream error: {type(e).__name__}")

        def do_POST(self):
            if self._route() != "/chat/completions":
                audit.write(event="refused", path=self.path.split("?", 1)[0])
                return self._error(404, "sayNo: only /chat/completions is proxied (fail-closed)")
            try:
                length = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, json.JSONDecodeError):
                return self._error(400, "sayNo: invalid JSON body")
            wants_stream = bool(payload.get("stream"))
            try:
                masked, counts = core.mask_request(payload)
            except Blocked as b:
                audit.write(event="blocked", status=b.status, reason=b.message,
                            kinds=dict(Counter(f["kind"] for f in b.detail.get("findings", []))))
                return self._error(b.status, b.message, b.detail)
            except Exception as e:  # noqa: BLE001  fail-closed on any masking error
                audit.write(event="blocked", status=500, reason=f"masking error {type(e).__name__}")
                return self._error(500, f"sayNo: masking failed ({type(e).__name__}); nothing was sent")
            if wants_stream:
                masked["stream"] = False
                masked.pop("stream_options", None)
            data = json.dumps(masked, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(upstream + "/chat/completions", data=data,
                                         headers=self._upstream_headers(), method="POST")
            started = time.time()
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    raw, status = resp.read(), resp.status
            except urllib.error.HTTPError as e:
                audit.write(event="upstream_error", status=e.code, masked=dict(counts))
                return self._send(e.code, e.read())
            except Exception as e:  # noqa: BLE001
                audit.write(event="upstream_error", status=502, reason=type(e).__name__)
                return self._error(502, f"sayNo: upstream error: {type(e).__name__}")
            try:
                body = core.unmask_response(json.loads(raw))
            except (ValueError, json.JSONDecodeError):
                return self._send(status, raw)
            audit.write(event="forwarded", status=status, masked=dict(counts),
                        ms=int((time.time() - started) * 1000), stream=wants_stream)
            if wants_stream:
                return self._send(status, _sse_from_completion(body), "text/event-stream")
            return self._send(status, json.dumps(body, ensure_ascii=False).encode("utf-8"))

    return Handler


def serve(core: MaskingCore, upstream: str, host: str, port: int, audit: Audit) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("sayNo proxy only binds to loopback (127.0.0.1 / ::1)")
    return ThreadingHTTPServer((host, port), make_handler(core, upstream, audit))
