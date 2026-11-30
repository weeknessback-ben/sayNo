"""Engagement scope: what must be censored, and what may pass."""

from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_GENERIC_LABELS = frozenset(
    """
    www api app apps admin auth login sso portal dashboard console static cdn assets img images
    media mail smtp imap pop mx webmail vpn remote dev development stage staging uat qa test
    prod production beta alpha internal intranet extranet corp m mobile web ws wss gateway gw
    proxy edge lb ns ns1 ns2 dns ftp sftp git gitlab jenkins ci docs doc help support status
    blog shop store pay payment payments billing account accounts my id identity oauth graphql
    rest v1 v2 v3 backend frontend
    """.split()
)


@dataclass
class Scope:
    domains: list[str] = field(default_factory=list)
    cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)
    people: list[str] = field(default_factory=list)
    orgs: list[str] = field(default_factory=list)
    terms: list[str] = field(default_factory=list)
    allow_domains: list[str] = field(default_factory=list)
    allow_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)
    allow_terms: list[str] = field(default_factory=list)
    generic_labels: frozenset[str] = DEFAULT_GENERIC_LABELS
    mask_all_ipv4: bool = True
    mask_all_ipv6: bool = True
    mask_all_emails: bool = True
    images: str = "block"  # block | allow

    @classmethod
    def load(cls, path: Path) -> "Scope":
        data = tomllib.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        s = data.get("scope", {})
        a = data.get("allow", {})
        p = data.get("policy", {})

        def nets(values):
            out = []
            for v in values or []:
                out.append(ipaddress.ip_network(str(v).strip(), strict=False))
            return out

        def clean(values):
            return [str(v).strip() for v in (values or []) if str(v).strip()]

        labels = DEFAULT_GENERIC_LABELS
        if "generic_labels" in p:
            labels = frozenset(x.lower() for x in clean(p["generic_labels"]))
        images = str(p.get("images", "block")).lower()
        if images not in ("block", "allow"):
            raise ValueError("policy.images must be 'block' or 'allow'")
        return cls(
            domains=[d.lower().strip(".") for d in clean(s.get("domains"))],
            cidrs=nets(s.get("cidrs")),
            people=clean(s.get("people")),
            orgs=clean(s.get("orgs")),
            terms=clean(s.get("terms")),
            allow_domains=[d.lower().strip(".") for d in clean(a.get("domains"))],
            allow_cidrs=nets(a.get("cidrs")),
            allow_terms=clean(a.get("terms")),
            generic_labels=labels,
            mask_all_ipv4=bool(p.get("mask_all_ipv4", True)),
            mask_all_ipv6=bool(p.get("mask_all_ipv6", True)),
            mask_all_emails=bool(p.get("mask_all_emails", True)),
            images=images,
        )

    def scope_root(self, host: str) -> str | None:
        """Return the scope domain that ``host`` equals or is a subdomain of."""
        host = host.lower().strip(".")
        best = None
        for d in self.domains:
            if host == d or host.endswith("." + d):
                if best is None or len(d) > len(best):
                    best = d
        return best

    def domain_allowed(self, host: str) -> bool:
        """Allow-listed and not overridden by scope.

        Scope always wins: an allow entry only exempts a host when it is more
        specific than the scope domain covering that host (allow
        ``status.client.co.id`` under scope ``client.co.id``). A typo that puts a
        scope domain into [allow] therefore cannot switch masking off.
        """
        host = host.lower().strip(".")
        matches = [d for d in self.allow_domains if host == d or host.endswith("." + d)]
        if not matches:
            return False
        root = self.scope_root(host)
        return root is None or max(len(d) for d in matches) > len(root)

    def ip_allowed(self, ip) -> bool:
        return any(ip in n for n in self.allow_cidrs if n.version == ip.version)

    def ip_in_scope(self, ip) -> bool:
        return any(ip in n for n in self.cidrs if n.version == ip.version)
