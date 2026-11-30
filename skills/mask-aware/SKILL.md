---
name: mask-aware
description: How to work with sayNo masked content. Use whenever the context contains tokens such as d-xxxxxxxx.masked.invalid, l-xxxxxx, u-xxxxxxxx@..., IPs in 240.0.0.0/4, 2001:db8:... addresses, SECRET_*, PERSON_*, ORG_*, TERM_*, PHONE_*, NIK_*, NPWP_*, CARD_* or BLOB_* identifiers.
triggers:
- masked.invalid
- sayno
---

# Working with sayNo masked content

Sensitive values in this conversation were replaced **before** they reached you. A local proxy restores the real values in your tool calls before they run and masks every tool output again before you see it. You work only with tokens, and that is enough to do the job.

## What the tokens mean

| Token | Stands for | Structure you can rely on |
|---|---|---|
| `d-3f9a2c1d.masked.invalid` | a scope domain | the same token is the same domain everywhere |
| `api.l-1a2b3c.d-3f9a2c1d.masked.invalid` | a host under it | generic labels (`api`, `www`, `vpn`...) are kept; `l-...` are other labels |
| `u-91c2e0aa@d-3f9a2c1d.masked.invalid` | an e-mail | the domain token matches the host token |
| `242.129.230.41`, `242.129.230.42` | IPv4 in 240.0.0.0/4 | same first three octets = same real /24; the last octet is real |
| `2001:db8:...` | an IPv6 address | one token per address |
| `SECRET_JWT_...`, `SECRET_AWS_KEY_...`, `SECRET_ASSIGNMENT_...` | credentials | usable as-is in commands; the proxy substitutes the real value |
| `PERSON_...`, `ORG_...`, `TERM_...` | names, companies, code names | identical token = identical entity |
| `PHONE_`, `NIK_`, `NPWP_`, `CARD_`, `BLOB_` | personal data / encoded blobs | opaque |

## Rules

1. **Use tokens verbatim** in commands, code, file edits, URLs, headers and reports. `curl -H "Authorization: Bearer SECRET_JWT_cb59d07874" https://api.d-b380179a.masked.invalid/v1/users` works: the proxy rewrites it before execution.
2. **Never alter a token.** Do not shorten, re-case, translate, pluralise or "fix" it, and do not add or remove characters. A changed token cannot be restored.
3. **Never try to guess or reverse** what a token stands for, and never ask the user to reveal it. Reason about structure and relationships instead.
4. **Do not invent new tokens** in the same formats. Write new placeholders in a clearly different style, such as `<NEW_HOST>`.
5. When a value must stay secret even in local output, say so and keep the `SECRET_*` token in reports. The user unmasks reports locally with `sayno unmask`.
6. If a request was blocked with `sayNo: blocked ...`, do not try to work around it, for example by encoding or splitting data. Tell the user which kind was flagged so they can extend the scope or redact the source.
7. Images are blocked by default because they cannot be masked. Ask the user for a redacted image or a text description.
