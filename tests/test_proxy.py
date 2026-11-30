"""End-to-end: client -> sayNo proxy -> fake upstream LLM that records what it saw."""

import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from helpers import make_masker
from sayno.proxy import Audit, MaskingCore, serve

SECRET_ORIGINALS = ["bankxyz.co.id", "10.20.30.41", "Budi Santoso", "Hunter2024!", "budi.santoso"]


class FakeUpstream(BaseHTTPRequestHandler):
    seen: list = []
    reply: dict = {}

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        FakeUpstream.seen.append(body.decode("utf-8"))
        payload = json.loads(body)
        # Echo the masked user text back and call a tool with the masked host/ip/secret.
        user = payload["messages"][-1]["content"]
        reply = FakeUpstream.reply or {
            "id": "x", "object": "chat.completion", "created": 1, "model": payload["model"],
            "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
                "role": "assistant", "content": "Echo: " + user,
                "tool_calls": [{"id": "c1", "type": "function", "function": {
                    "name": "terminal", "arguments": json.dumps({"command": "curl " + user.split()[-1]})}}]}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }
        out = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def post(url, payload, path="/v1/chat/completions"):
    req = urllib.request.Request(url + path, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer k"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode(), r.headers.get("Content-Type")
    except urllib.error.HTTPError as e:
        with e:
            return e.code, e.read().decode(), e.headers.get("Content-Type")


class ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.up = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstream)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        masker, d = make_masker()
        cls.dir = d
        cls.proxy = serve(MaskingCore(masker), f"http://127.0.0.1:{cls.up.server_port}/v1",
                          "127.0.0.1", 0, Audit(d / "audit.log"))
        threading.Thread(target=cls.proxy.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.proxy.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.proxy.shutdown()
        cls.up.shutdown()

    def setUp(self):
        FakeUpstream.seen.clear()
        FakeUpstream.reply = {}

    def chat(self, text, **extra):
        payload = {"model": "m", "messages": [
            {"role": "system", "content": "You audit hosts for Budi Santoso."},
            {"role": "tool", "tool_call_id": "t0", "content": "password=Hunter2024! from 10.20.30.41"},
            {"role": "user", "content": text}], **extra}
        return post(self.url, payload)

    def test_upstream_never_sees_originals_and_tool_args_are_unmasked(self):
        status, body, _ = self.chat("scan https://api.bankxyz.co.id")
        self.assertEqual(status, 200, body)
        seen = FakeUpstream.seen[0]
        for original in SECRET_ORIGINALS:
            self.assertNotIn(original, seen, original)
        msg = json.loads(body)["choices"][0]["message"]
        self.assertIn("https://api.bankxyz.co.id", msg["content"])
        args = json.loads(msg["tool_calls"][0]["function"]["arguments"])
        self.assertEqual(args["command"], "curl https://api.bankxyz.co.id")

    def test_stream_is_replayed_as_sse_and_unmasked(self):
        status, body, ctype = self.chat("scan https://api.bankxyz.co.id", stream=True)
        self.assertEqual(status, 200)
        self.assertIn("text/event-stream", ctype)
        self.assertTrue(body.rstrip().endswith("data: [DONE]"))
        self.assertIn("api.bankxyz.co.id", body)
        self.assertFalse(json.loads(FakeUpstream.seen[0])["stream"])

    def test_images_blocked(self):
        status, body, _ = post(self.url, {"model": "m", "messages": [{"role": "user", "content": [
            {"type": "text", "text": "look"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]}]})
        self.assertEqual(status, 400)
        self.assertIn("image", body)
        self.assertEqual(FakeUpstream.seen, [])

    def test_residual_leak_is_blocked_fail_closed(self):
        # Every character HTML-encoded: no detector sees the scope domain, the verifier
        # decodes it, so the request must be blocked and nothing sent upstream.
        encoded = "".join(f"&#{ord(c)};" for c in "core.bankxyz.co.id")
        status, body, _ = self.chat("encoded host " + encoded)
        self.assertEqual(status, 403, body)
        self.assertIn("blocked", body)
        self.assertEqual(FakeUpstream.seen, [])

    def test_other_routes_refused(self):
        status, _, _ = post(self.url, {"input": "Budi Santoso"}, path="/v1/responses")
        self.assertEqual(status, 404)
        self.assertEqual(FakeUpstream.seen, [])

    def test_audit_log_has_no_values(self):
        self.chat("scan https://api.bankxyz.co.id")
        log = (self.dir / "audit.log").read_text()
        for original in SECRET_ORIGINALS:
            self.assertNotIn(original, log)
        self.assertIn('"event": "forwarded"', log)


if __name__ == "__main__":
    unittest.main()
