# sayNo

**Let the AI work on sensitive content without ever seeing it.**

sayNo replaces sensitive values with **deterministic, keyed (HMAC-SHA256) tokens that keep their syntax**, stores the originals in a **local encrypted vault**, and restores them only on your side. An OpenAI-compatible proxy enforces this for AI agents: the model sees tokens, and your tools run with real values.

```
Budi Santoso logged in to https://vpn.core.bankxyz.co.id from 10.20.30.41 with password=Hunter2024!
                         ⇣ what the model sees
PERSON_ff0534bd logged in to https://vpn.l-1a2b3c.d-b380179a.masked.invalid from 242.129.230.41 with password=SECRET_ASSIGNMENT_78302cfdd8
```

## Why not plain hashing or Presidio?

| Approach | Problem |
|---|---|
| `sha256(value)` | Low-entropy data (IPs, phone numbers, e-mails from a list) can be brute-forced back. |
| Presidio `<PERSON_1>` numbering (e.g. the LiteLLM guardrail) | Numbers are assigned per text, so one entity gets different tokens across messages, and tool-call arguments are not unmasked, which breaks agent loops. |
| Asking the agent to "avoid" secrets (a skill alone) | The agent reads raw files with its tools, so the content still reaches the model. Enforcement has to sit at the model boundary. |

sayNo uses **HMAC with a per-engagement secret key**. The same value always gets the same token, so the model can correlate entities, but the token cannot be reversed or recomputed without the key. "Reverse masking" is a **vault lookup**, not hash reversal.

## Token formats (syntax-preserving)

| Original | Token | Kept for the model |
|---|---|---|
| `api.core.bankxyz.co.id` | `api.l-1a2b3c.d-b380179a.masked.invalid` | valid hostname, generic labels, the same domain token everywhere |
| `budi@bankxyz.co.id` | `u-a0b790b6@d-b380179a.masked.invalid` | the e-mail domain matches the host token |
| `10.20.30.41`, `10.20.30.42` | `242.129.230.41`, `242.129.230.42` | valid IPv4 in reserved 240.0.0.0/4; same /24 stays together |
| `fe80::1ff:fe23:4567:890a` | `2001:db8:…` | valid IPv6 (documentation prefix) |
| JWT, AWS/GitHub/GitLab/Slack/Google/Stripe/OpenAI keys, bearer/URL credentials, `password=…` | `SECRET_<KIND>_<hash>` | usable in commands; the proxy substitutes the real value |
| scope people / orgs / terms | `PERSON_…` `ORG_…` `TERM_…` | identity across messages |
| Indonesian phone / NIK / NPWP, Luhn-valid cards | `PHONE_…` `NIK_…` `NPWP_…` `CARD_…` | opaque |
| base64 blobs that decode to sensitive text | `BLOB_…` | opaque |

## Layers of protection

1. **Scope list** (`scope.toml`): client domains, CIDRs, people, organisations and code names. This is the most reliable detector.
2. **Structured detectors**: e-mail, IPv4/IPv6, secrets (a gitleaks-style subset), Indonesian IDs, cards, and decode-then-scan of base64.
3. **Verifier (fail-closed)**: scans the outgoing payload again, including URL- and HTML-decoded variants. Any finding **blocks** the request, and nothing is sent.
4. **Images blocked** by default (they cannot be masked as text). Redact them first.
5. **Encrypted vault**: Fernet (AES-128-CBC + HMAC) with keys derived from a 0600 master key. `sayno destroy` crypto-shreds the engagement.
6. **Audit log**: counts per kind only, never values.

## Install

```bash
uv tool install git+https://github.com/weeknessback-ben/sayNo   # or: pip install -e .
```

Requires Python 3.11+ and `cryptography`.

## Quick start

```bash
sayno init acme-2026                                  # key + vault + scope.toml (0700 dir, 0600 key)
$EDITOR ~/.sayno/engagements/acme-2026/scope.toml     # fill [scope] first

sayno scan   acme-2026 notes.txt                      # what would be masked
sayno mask   acme-2026 notes.txt > notes.masked.txt   # exit 3 if anything would still leak
sayno verify acme-2026 notes.masked.txt               # exit 1 if anything leaks
sayno unmask acme-2026 report.md > report.final.md    # local only

sayno serve acme-2026 --upstream https://api.openai.com/v1 --port 18950
# point the agent at http://127.0.0.1:18950/v1 (same model, same API key)

sayno destroy acme-2026 --yes                         # end of engagement
```

### Proxy behaviour

- `POST …/chat/completions`: masks every message (system, user, assistant, **tool outputs**, earlier tool-call arguments), verifies, forwards, then **unmasks the content and tool-call arguments** in the response.
- `stream: true` is answered by buffering one upstream completion and replaying it as SSE.
- `GET …/models` is passed through. **Every other route is refused** (fail-closed).
- Binds to loopback only.

### Run as a service (systemd user unit)

```bash
cp contrib/systemd/sayno@.service ~/.config/systemd/user/
printf 'SAYNO_UPSTREAM=https://api.example.com/v1\nSAYNO_PORT=18950\n' > ~/.sayno/engagements/<eng>/serve.env
chmod 600 ~/.sayno/engagements/<eng>/serve.env
systemctl --user daemon-reload && systemctl --user enable --now sayno@<eng>
```

Run one instance per engagement, each on its own port.

### OpenHands / Agent Canvas

1. Run the proxy for the engagement (service above).
2. **LLM profile**: copy your working profile in `~/.openhands/profiles/` to `<name>-masked.json` and change only `base_url` to `http://127.0.0.1:<port>/v1`. The encrypted API key, model and settings stay the same.
3. **Agent profile**: create one (for example `masked`) whose `llm_profile_ref` is the masked LLM profile and whose `system_message_suffix` contains the `mask-aware` rules, so they are always active. Start engagement conversations with this agent profile.
4. Install the skills (`skills/mask-aware`, `skills/sayno-engagement`), for example with the OpenHands SDK `install_skill(<path>)`. The repo root is also a Claude Code / OpenHands plugin (`.claude-plugin/plugin.json`, `skills/`).

Verified end-to-end with Agent Canvas 1.46 / agent-server 1.64.1. The agent read a file containing an internal IP, e-mail and password, the model only ever received tokens (confirmed in `audit.log`), and the agent's terminal command ran with the real IP because the proxy restores tool-call arguments.

## Skills

| Skill | For |
|---|---|
| [`mask-aware`](skills/mask-aware/SKILL.md) | the model: what each token means; use tokens verbatim, never alter or reverse them |
| [`sayno-engagement`](skills/sayno-engagement/SKILL.md) | the operator: init, scope, verify, proxy, unmask, destroy |

## Limits (read this)

- **No detector is perfect for free text.** Contextual hints ("the largest bank with a blue logo"), lengths and frequencies can still reveal things. Keep the scope list complete, and review `audit.log` and blocked requests.
- Deterministic tokens deliberately reveal **equality** ("these two hosts are the same"). That is what makes them useful. Use one engagement per client so tokens cannot be linked across clients.
- With `mask_all_ipv4 = true`, version strings that look like IPv4 (`1.2.3.4`) are masked too. Masking fails toward censoring.
- Unmask only on your machine. Never paste unmasked output back into a model conversation.

## Development

```bash
PYTHONPATH=src:tests python3 -m unittest discover -s tests -v
```

The tests include an end-to-end proxy run against a fake upstream. It asserts that no original value ever reaches the upstream, that tool-call arguments come back unmasked, that streaming works, and that images, residual leaks and unknown routes are blocked.
