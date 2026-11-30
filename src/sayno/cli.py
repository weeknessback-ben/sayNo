"""sayno command line."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from . import __version__
from .engine import Masker
from .proxy import Audit, MaskingCore, serve
from .scope import Scope
from .vault import Keys, Vault, create_master_key, engagement_dir, load_master_key, sayno_home

SCOPE_TEMPLATE = (Path(__file__).parent / "scope_template.toml")


def open_engagement(name: str) -> tuple[Path, Masker, Scope]:
    d = engagement_dir(name)
    key = d / "master.key"
    if not key.exists():
        raise SystemExit(f"sayno: engagement '{name}' not found. Run: sayno init {name}")
    scope = Scope.load(d / "scope.toml")
    vault = Vault(d / "vault.db", Keys(load_master_key(key)))
    return d, Masker(scope, vault), scope


def read_input(path: str | None) -> str:
    if path in (None, "-"):
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8")


def cmd_init(a):
    d = engagement_dir(a.engagement)
    if (d / "master.key").exists() and not a.force:
        raise SystemExit(f"sayno: engagement '{a.engagement}' already exists at {d}")
    d.mkdir(parents=True, exist_ok=True)
    d.chmod(0o700)
    if a.force and (d / "master.key").exists():
        (d / "master.key").unlink()
        for f in ("vault.db",):
            if (d / f).exists():
                (d / f).unlink()
    create_master_key(d / "master.key")
    if not (d / "scope.toml").exists():
        shutil.copyfile(SCOPE_TEMPLATE, d / "scope.toml")
    print(f"Created engagement '{a.engagement}' at {d}\nEdit {d / 'scope.toml'} before masking anything.")


def cmd_list(a):
    root = sayno_home() / "engagements"
    for d in sorted(root.iterdir()) if root.exists() else []:
        if (d / "master.key").exists():
            print(d.name)


def cmd_mask(a):
    _, m, _ = open_engagement(a.engagement)
    r = m.mask(read_input(a.file))
    sys.stdout.write(r.text)
    if a.stats:
        print(json.dumps(dict(r.counts)), file=sys.stderr)
    findings = m.verify(r.text)
    if findings:
        print(f"sayno: WARNING {len(findings)} finding(s) remain after masking; do not send this output.",
              file=sys.stderr)
        sys.exit(3)


def cmd_unmask(a):
    _, m, _ = open_engagement(a.engagement)
    sys.stdout.write(m.unmask(read_input(a.file)))


def cmd_verify(a):
    _, m, _ = open_engagement(a.engagement)
    findings = m.verify(read_input(a.file))
    for f in findings:
        print(f"{f['kind']:<24} at={f['at']:<8} {f['preview']}")
    print(f"{len(findings)} finding(s)", file=sys.stderr)
    sys.exit(1 if findings else 0)


def cmd_scan(a):
    _, m, _ = open_engagement(a.engagement)
    for s in m.detect(read_input(a.file)):
        print(f"{s.kind:<24} {s.start:>7}-{s.end:<7}")


def cmd_stats(a):
    _, m, _ = open_engagement(a.engagement)
    print(json.dumps(m.vault.stats(), indent=2))


def cmd_destroy(a):
    d = engagement_dir(a.engagement)
    if not d.exists():
        raise SystemExit(f"sayno: engagement '{a.engagement}' not found")
    if not a.yes:
        raise SystemExit("sayno: destroying deletes the key and vault forever (tokens become unresolvable). "
                         "Re-run with --yes to confirm.")
    shutil.rmtree(d)
    print(f"Destroyed engagement '{a.engagement}' (crypto-shredded).")


def cmd_serve(a):
    d, m, scope = open_engagement(a.engagement)
    images = a.images or scope.images
    core = MaskingCore(m, images=images)
    server = serve(core, a.upstream, a.host, a.port, Audit(d / "audit.log"))
    print(f"sayNo proxy for '{a.engagement}' on http://{a.host}:{a.port}/v1 -> {a.upstream} "
          f"(images: {images}). Ctrl-C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main(argv=None):
    p = argparse.ArgumentParser(prog="sayno", description="Reversible keyed masking for AI workflows.")
    p.add_argument("--version", action="version", version=f"sayno {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create an engagement (key, vault, scope.toml)")
    s.add_argument("engagement")
    s.add_argument("--force", action="store_true", help="replace key and vault (old tokens become unresolvable)")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("list", help="list engagements")
    s.set_defaults(fn=cmd_list)

    for name, fn, helptext in (
        ("mask", cmd_mask, "mask a file or stdin"),
        ("unmask", cmd_unmask, "restore originals in a file or stdin (local use only)"),
        ("verify", cmd_verify, "exit 1 if anything sensitive remains"),
        ("scan", cmd_scan, "list detections without masking"),
    ):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("engagement")
        s.add_argument("file", nargs="?", default="-")
        if name == "mask":
            s.add_argument("--stats", action="store_true", help="print counts per kind to stderr")
        s.set_defaults(fn=fn)

    s = sub.add_parser("stats", help="token counts per kind")
    s.add_argument("engagement")
    s.set_defaults(fn=cmd_stats)

    s = sub.add_parser("destroy", help="delete key + vault (crypto-shred)")
    s.add_argument("engagement")
    s.add_argument("--yes", action="store_true")
    s.set_defaults(fn=cmd_destroy)

    s = sub.add_parser("serve", help="run the OpenAI-compatible masking proxy")
    s.add_argument("engagement")
    s.add_argument("--upstream", required=True, help="upstream base URL, e.g. https://api.openai.com/v1")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=18950)
    s.add_argument("--images", choices=("block", "allow"), help="override policy.images")
    s.set_defaults(fn=cmd_serve)

    a = p.parse_args(argv)
    try:
        a.fn(a)
    except ValueError as e:
        raise SystemExit(f"sayno: {e}")


if __name__ == "__main__":
    main()
