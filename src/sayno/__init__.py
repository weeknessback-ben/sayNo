"""sayNo: reversible, keyed masking so an AI can reason over sensitive content
without ever seeing it.

Sensitive values are replaced with deterministic HMAC tokens that keep their
syntax (a masked domain is still a valid hostname, a masked IP is still an IP),
so the model can correlate entities and write working commands. Originals stay
in a local encrypted vault and are restored only on the local side.
"""

__version__ = "0.1.0"
