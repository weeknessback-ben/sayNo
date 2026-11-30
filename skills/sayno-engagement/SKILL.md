---
name: sayno-engagement
description: Set up and operate a sayNo masking engagement - create the key and vault, fill the scope, run the masking proxy for an AI agent, verify files before sharing, unmask final reports locally, and crypto-shred at the end. Use when the user wants to protect client or personal data from an LLM provider while still letting the AI work with it.
---

# Operating a sayNo engagement

sayNo replaces sensitive values with deterministic HMAC tokens that keep their syntax (hosts, e-mails and IPs stay valid), stores the originals in a local encrypted vault, and restores them only on the local side. Use one engagement per client or project, because the key scopes the token space.

The CLI is `sayno` (install: `uv tool install git+https://github.com/<owner>/sayNo` or `pip install -e .` in the repo). Engagements live in `~/.sayno/engagements/<name>/`; override the location with `SAYNO_HOME`.

## 1. Create the engagement and fill the scope (required)

```bash
sayno init acme-2026
$EDITOR ~/.sayno/engagements/acme-2026/scope.toml
```

Put everything you already know into `[scope]`: client domains, CIDRs, people, company names, project code names and internal usernames. This list is the most reliable detector. Regexes and secret patterns cover the rest: e-mail, IPv4/IPv6, JWT, cloud and API keys, bearer and URL credentials, password assignments, Indonesian phone/NIK/NPWP, Luhn-valid cards, and base64 blobs that decode to sensitive text. Add public infrastructure to `[allow]` so it stays readable.

## 2. Check before you trust it

```bash
sayno scan   acme-2026 sample.txt   # what would be masked
sayno mask   acme-2026 sample.txt > sample.masked.txt
sayno verify acme-2026 sample.masked.txt   # exit 1 = something still leaks
```

`verify` also decodes URL- and HTML-encoded text. Any finding means the scope needs another entry, or the source needs manual redaction.

## 3. Route the AI agent through the proxy

```bash
sayno serve acme-2026 --upstream https://kenari.id/v1 --port 18950
```

Point the agent's OpenAI-compatible base URL at `http://127.0.0.1:18950/v1`, keeping the same model and API key. In OpenHands, create a separate LLM profile (for example `<model>-masked`) with that base URL, and use it only for engagement conversations. The proxy:

- masks every message, including tool outputs and earlier tool-call arguments;
- verifies the outgoing payload and **blocks** it (HTTP 403, nothing sent) if anything sensitive remains;
- blocks images unless `policy.images = "allow"`;
- unmasks response text **and tool-call arguments**, so commands run with real values;
- refuses every route except `/chat/completions` and `/models`;
- writes `audit.log` with counts only, never values.

Load the `mask-aware` skill (or put its rules in the agent's system prompt) so the model handles tokens correctly.

## 4. Unmask results locally

```bash
sayno unmask acme-2026 report.md > report.final.md
```

Unmask only on your machine. Never paste unmasked output back into a model conversation.

## 5. Close the engagement

```bash
sayno destroy acme-2026 --yes   # deletes key + vault: every token becomes unresolvable
```

## Limits to state plainly

- Detection of free text is never perfect. Contextual hints ("the biggest bank with a blue logo"), text length and token frequency can still reveal things. Keep the scope list complete and review `audit.log` and blocked requests.
- `mask_all_ipv4` also masks version strings that look like IPs (for example `1.2.3.4`). This is deliberate: masking fails toward censoring.
- Streaming is served by buffering one upstream completion and replaying it as SSE.
- The proxy binds to loopback only.
