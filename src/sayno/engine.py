"""Masking engine: detect -> tokenize (mask) -> resolve (unmask) -> verify.

Token formats (all deterministic per engagement key, syntax-preserving):

    host under a scope domain  api.l-1a2b3c.d-3f9a2c1d.masked.invalid
    e-mail                     u-91c2e0aa@d-3f9a2c1d.masked.invalid
    IPv4                       240.17.203.41   (/24 kept together, last octet kept)
    IPv6                       2001:db8:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx
    secrets                    SECRET_JWT_7be1c2d3e4
    other PII / scope terms    PERSON_.. ORG_.. TERM_.. PHONE_.. NIK_.. NPWP_.. CARD_.. BLOB_..

Same input -> same token, so a model can correlate entities across messages.
Tokens cannot be reversed without the engagement key; originals live only in
the local encrypted vault.
"""

from __future__ import annotations

import base64
import binascii
import html
import ipaddress
import re
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field

from .scope import Scope
from .vault import Vault

MASK_SUFFIX = "masked.invalid"

# ---------------------------------------------------------------------------
# Token recognition (used for unmask and to keep masking idempotent)
# ---------------------------------------------------------------------------

_TOKEN_PATTERNS = [
    ("domain", r"d-[0-9a-f]{8,16}\.masked\.invalid"),
    ("label", r"(?<![A-Za-z0-9-])l-[0-9a-f]{6,16}(?![A-Za-z0-9-])"),
    ("local", r"(?<![A-Za-z0-9-])u-[0-9a-f]{8,16}(?![A-Za-z0-9-])"),
    ("ipv4", r"(?<![\d.])2(?:4\d|5[0-5])\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?(?!\.?\d)"),
    ("ipv6", r"2001:db8(?::[0-9a-f]{4}){6}"),
    ("typed", r"\b(?:PERSON|ORG|TERM|PHONE|NIK|NPWP|CARD|BLOB)_[0-9a-f]{8,16}\b"),
    ("secret", r"\bSECRET_[A-Z0-9]+(?:_[A-Z0-9]+)*?_[0-9a-f]{10,16}\b"),
]
TOKEN_RE = re.compile("|".join(f"(?P<{k}>{p})" for k, p in _TOKEN_PATTERNS))

# ---------------------------------------------------------------------------
# Detectors
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: list[tuple[str, re.Pattern, int]] = [
    ("PRIVATE_KEY", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"), 0),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), 0),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b"), 0),
    ("GITHUB", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"), 0),
    ("GITLAB", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), 0),
    ("SLACK", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"), 0),
    ("GOOGLE_API", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), 0),
    ("API_KEY", re.compile(r"\bsk-(?:proj-|ant-[a-z0-9]+-)?[A-Za-z0-9_-]{20,}\b"), 0),
    ("STRIPE", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), 0),
    ("TELEGRAM_BOT", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"), 0),
    ("BEARER", re.compile(
        r"(?i)\b(?:authorization|proxy-authorization)\s*[:=]\s*[\"']?(?:bearer|basic|token|digest)\s+"
        r"([A-Za-z0-9._~+/=-]{8,})"), 1),
    ("URL_CRED", re.compile(r"\b[a-z][a-z0-9+.-]*://([^\s:/@]+:[^\s/@]+)@"), 1),
    ("ASSIGNMENT", re.compile(
        r"(?i)\b(?:password|passwd|pwd|pass|secret|api[_-]?key|apikey|access[_-]?token|"
        r"auth[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|session[_-]?id|"
        r"cookie|token)\b[\"']?\s*[:=]\s*[\"']?([^\s\"'&,;<>()\[\]{}]{6,})"), 1),
]

_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})")
_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\.?\d)")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Za-z_:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![0-9A-Za-z_:])")
_NPWP_RE = re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}(?!\d)")
_NIK_RE = re.compile(r"(?<!\d)\d{16}(?!\d)")
_CARD_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
_PHONE_RE = re.compile(r"(?<![\w+])(?:\+62|62|0)8[1-9](?:[ -]?\d){6,11}(?!\d)|(?<![\w+])\+[1-9]\d{7,14}(?!\d)")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=])")

_IPV4_TOKEN_NET = ipaddress.ip_network("240.0.0.0/4")
_IPV6_TOKEN_NET = ipaddress.ip_network("2001:db8::/32")

# Priorities: higher wins when spans overlap.
P_SECRET, P_EMAIL, P_HOST, P_IP, P_ID, P_PHONE, P_TERM, P_BLOB = 100, 80, 70, 60, 55, 50, 40, 30


_CODE_REF_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Za-z_][A-Za-z0-9_]*$|^[A-Z][A-Z0-9_]{2,}$")


def _looks_like_reference(value: str) -> bool:
    """Code/env references (config.db.password, DB_PASSWORD, $VAR, {{tpl}}), not secret values."""
    return bool(_CODE_REF_RE.match(value)) or value.startswith(("$", "%", "{{", "process.env", "os.environ"))


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _valid_nik(d: str) -> bool:
    prov, day, month = int(d[0:2]), int(d[6:8]), int(d[8:10])
    return 11 <= prov <= 94 and (1 <= day <= 31 or 41 <= day <= 71) and 1 <= month <= 12


@dataclass
class Span:
    start: int
    end: int
    kind: str
    priority: int
    value: str
    meta: dict = field(default_factory=dict)


@dataclass
class MaskResult:
    text: str
    counts: Counter


class Masker:
    def __init__(self, scope: Scope, vault: Vault):
        self.scope = scope
        self.vault = vault
        self._term_res = self._build_term_res()
        self._host_re = self._build_host_re()

    # -- regex builders ------------------------------------------------------

    def _build_term_res(self) -> list[tuple[str, re.Pattern]]:
        out = []
        for kind, values in (("PERSON", self.scope.people), ("ORG", self.scope.orgs), ("TERM", self.scope.terms)):
            long_terms = sorted({v for v in values if len(v) >= 5}, key=len, reverse=True)
            short_terms = sorted({v for v in values if len(v) < 5}, key=len, reverse=True)
            if long_terms:
                out.append((kind, re.compile("|".join(re.escape(t) for t in long_terms), re.I)))
            if short_terms:
                out.append((kind, re.compile(
                    r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(t) for t in short_terms) + r")(?![A-Za-z0-9])", re.I)))
        return out

    def _build_host_re(self) -> re.Pattern | None:
        if not self.scope.domains:
            return None
        roots = "|".join(re.escape(d) for d in sorted(self.scope.domains, key=len, reverse=True))
        return re.compile(r"(?<![A-Za-z0-9-])((?:[A-Za-z0-9-]+\.)*(?:" + roots + r"))(?![A-Za-z0-9-])", re.I)

    # -- detection -----------------------------------------------------------

    def detect(self, text: str) -> list[Span]:
        protected = [(m.start(), m.end()) for m in TOKEN_RE.finditer(text)]
        cands: list[Span] = []

        for kind, rx, group in _SECRET_PATTERNS:
            for m in rx.finditer(text):
                s, e = m.span(group)
                if s < 0 or e <= s:
                    continue
                if kind == "ASSIGNMENT" and _looks_like_reference(m.group(group)):
                    continue
                cands.append(Span(s, e, "SECRET_" + kind, P_SECRET, m.group(group)))

        for m in _EMAIL_RE.finditer(text):
            local, domain = m.group(1), m.group(2)
            if domain.lower().endswith(MASK_SUFFIX) or self.scope.domain_allowed(domain):
                continue
            in_scope = self.scope.scope_root(domain) is not None
            if not (in_scope or self.scope.mask_all_emails):
                continue
            cands.append(Span(m.start(), m.end(), "EMAIL", P_EMAIL, m.group(0), {"local": local, "domain": domain}))

        if self._host_re:
            for m in self._host_re.finditer(text):
                host = m.group(1)
                if self.scope.domain_allowed(host):
                    continue
                cands.append(Span(m.start(1), m.end(1), "HOST", P_HOST, host))

        for m in _IPV4_RE.finditer(text):
            try:
                ip = ipaddress.IPv4Address(m.group(0))
            except ValueError:
                continue
            if ip in _IPV4_TOKEN_NET or ip.is_loopback or ip.is_unspecified or self.scope.ip_allowed(ip):
                continue
            if not (self.scope.mask_all_ipv4 or self.scope.ip_in_scope(ip)):
                continue
            cands.append(Span(m.start(), m.end(), "IPV4", P_IP, m.group(0)))

        for m in _IPV6_RE.finditer(text):
            raw = m.group(1)
            if raw.count(":") < 2 or len([g for g in raw.split(":") if g]) < 2:
                continue
            try:
                ip = ipaddress.IPv6Address(raw)
            except ValueError:
                continue
            if ip in _IPV6_TOKEN_NET or ip.is_loopback or ip.is_unspecified or self.scope.ip_allowed(ip):
                continue
            if not (self.scope.mask_all_ipv6 or self.scope.ip_in_scope(ip)):
                continue
            cands.append(Span(m.start(1), m.end(1), "IPV6", P_IP, raw))

        for m in _NPWP_RE.finditer(text):
            cands.append(Span(m.start(), m.end(), "NPWP", P_ID + 3, m.group(0)))
        for m in _NIK_RE.finditer(text):
            if _valid_nik(m.group(0)):
                cands.append(Span(m.start(), m.end(), "NIK", P_ID + 2, m.group(0)))
        for m in _CARD_RE.finditer(text):
            digits = re.sub(r"[ -]", "", m.group(0))
            if 13 <= len(digits) <= 19 and _luhn(digits):
                cands.append(Span(m.start(), m.end(), "CARD", P_ID, m.group(0)))
        for m in _PHONE_RE.finditer(text):
            cands.append(Span(m.start(), m.end(), "PHONE", P_PHONE, m.group(0)))

        for kind, rx in self._term_res:
            for m in rx.finditer(text):
                if any(a.lower() == m.group(0).lower() for a in self.scope.allow_terms):
                    continue
                cands.append(Span(m.start(), m.end(), kind, P_TERM, m.group(0)))

        for m in _B64_RE.finditer(text):
            if self._blob_is_sensitive(m.group(0)):
                cands.append(Span(m.start(), m.end(), "BLOB", P_BLOB, m.group(0)))

        return self._resolve(cands, protected)

    def _blob_is_sensitive(self, blob: str) -> bool:
        s = blob.replace("-", "+").replace("_", "/")
        s += "=" * (-len(s) % 4)
        try:
            decoded = base64.b64decode(s, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return False
        if not decoded.isprintable() and not all(c.isprintable() or c in "\r\n\t" for c in decoded):
            return False
        return bool(self._raw_hits(decoded))

    @staticmethod
    def _resolve(cands: list[Span], protected: list[tuple[int, int]]) -> list[Span]:
        def overlaps(a0, a1, b0, b1):
            return a0 < b1 and b0 < a1

        cands.sort(key=lambda s: (-s.priority, -(s.end - s.start), s.start))
        taken: list[Span] = []
        for c in cands:
            if any(overlaps(c.start, c.end, p0, p1) for p0, p1 in protected):
                continue
            if any(overlaps(c.start, c.end, t.start, t.end) for t in taken):
                continue
            taken.append(c)
        taken.sort(key=lambda s: s.start)
        return taken

    # -- tokenization --------------------------------------------------------

    def _token(self, kind: str, value: str, fmt) -> str:
        fp = self.vault.fingerprint(kind, value)
        existing = self.vault.lookup_fp(fp)
        if existing:
            return existing
        for salt in range(64):
            token = fmt(self.vault.keys.digest(kind, value, salt))
            if not self.vault.token_exists(token):
                self.vault.put(token, kind, fp, value)
                return token
        raise RuntimeError(f"could not allocate a unique {kind} token")

    def _domain_token(self, root: str) -> str:
        return self._token("domain", root.lower(), lambda h: f"d-{h[:8]}.{MASK_SUFFIX}")

    def _label_token(self, label: str) -> str:
        return self._token("label", label.lower(), lambda h: f"l-{h[:6]}")

    def _host(self, host: str) -> str:
        root = self.scope.scope_root(host)
        if root is None:
            return host
        prefix = host[: len(host) - len(root)].rstrip(".")
        parts = []
        for label in prefix.split(".") if prefix else []:
            parts.append(label.lower() if label.lower() in self.scope.generic_labels else self._label_token(label))
        parts.append(self._domain_token(root))
        return ".".join(parts)

    def _ipv4(self, value: str) -> str:
        a, b, c, d = value.split(".")
        prefix = f"{int(a)}.{int(b)}.{int(c)}"

        def fmt(h):
            slot = int(h[:12], 16) % (16 * 65536)
            return f"{240 + slot // 65536}.{(slot // 256) % 256}.{slot % 256}"

        return f"{self._token('ipv4net', prefix, fmt)}.{int(d)}"

    def _ipv6(self, value: str) -> str:
        canon = ipaddress.IPv6Address(value).exploded

        def fmt(h):
            return "2001:db8:" + ":".join(h[i : i + 4] for i in range(0, 24, 4))

        return self._token("ipv6", canon, fmt)

    def _typed(self, prefix: str, value: str, n: int = 8) -> str:
        return self._token(prefix.lower(), value, lambda h: f"{prefix}_{h[:n]}")

    def _replacement(self, span: Span) -> str:
        k = span.kind
        if k.startswith("SECRET_"):
            return self._token(k.lower(), span.value, lambda h: f"{k}_{h[:10]}")
        if k == "EMAIL":
            local = self._token("local", span.meta["local"], lambda h: f"u-{h[:8]}")
            return f"{local}@{self._host(span.meta['domain'])}"
        if k == "HOST":
            return self._host(span.value)
        if k == "IPV4":
            return self._ipv4(span.value)
        if k == "IPV6":
            return self._ipv6(span.value)
        if k in ("PERSON", "ORG", "TERM"):
            canon = next(
                (t for t in (self.scope.people + self.scope.orgs + self.scope.terms) if t.lower() == span.value.lower()),
                span.value,
            )
            return self._typed(k, canon)
        return self._typed(k, span.value)

    # -- public API ------------------------------------------------------------

    def mask(self, text: str) -> MaskResult:
        if not text:
            return MaskResult(text, Counter())
        spans = self.detect(text)
        counts: Counter = Counter()
        out, pos = [], 0
        for s in spans:
            out.append(text[pos : s.start])
            out.append(self._replacement(s))
            counts[s.kind] += 1
            pos = s.end
        out.append(text[pos:])
        return MaskResult("".join(out), counts)

    def unmask(self, text: str) -> str:
        if not text:
            return text

        def repl(m: re.Match) -> str:
            tok = m.group(0)
            if m.lastgroup == "ipv4":
                parts = tok.split(".")
                original = self.vault.resolve(".".join(parts[:3]))
                if original is None:
                    return tok
                return original + ("." + parts[3] if len(parts) == 4 else "")
            original = self.vault.resolve(tok)
            return tok if original is None else original

        return TOKEN_RE.sub(repl, text)

    def _raw_hits(self, text: str) -> list[tuple[str, str]]:
        """Scope-level hits on raw text (domains, IPs in scope, terms, secrets)."""
        hits = []
        low = text.lower()
        for d in self.scope.domains:
            if d in low:
                hits.append(("HOST", d))
        for kind, rx in self._term_res:
            for m in rx.finditer(text):
                hits.append((kind, m.group(0)))
        for kind, rx, group in _SECRET_PATTERNS[:10]:
            if rx.search(text):
                hits.append(("SECRET_" + kind, "…"))
        for m in _IPV4_RE.finditer(text):
            try:
                ip = ipaddress.IPv4Address(m.group(0))
            except ValueError:
                continue
            if self.scope.ip_in_scope(ip):
                hits.append(("IPV4", m.group(0)))
        if _EMAIL_RE.search(text) and self.scope.mask_all_emails:
            for m in _EMAIL_RE.finditer(text):
                if not m.group(2).lower().endswith(MASK_SUFFIX) and not self.scope.domain_allowed(m.group(2)):
                    hits.append(("EMAIL", m.group(0)))
        return hits

    def verify(self, text: str) -> list[dict]:
        """Return findings that would leak. Empty list means safe to send."""
        findings = []
        for s in self.detect(text):
            findings.append({"kind": s.kind, "at": s.start, "preview": _preview(s.value)})
        # Decoded variants: catch URL/HTML-encoded scope data the regexes cannot see.
        for label, variant in (("url-decoded", urllib.parse.unquote(text)), ("html-decoded", html.unescape(text))):
            if variant != text:
                masked_variant = TOKEN_RE.sub(" ", variant)
                for kind, value in self._raw_hits(masked_variant):
                    findings.append({"kind": f"{kind}({label})", "at": -1, "preview": _preview(value)})
        return findings


def _preview(value: str) -> str:
    value = value.strip()
    if len(value) <= 4:
        return "*" * len(value)
    return value[:2] + "*" * min(len(value) - 2, 12)
