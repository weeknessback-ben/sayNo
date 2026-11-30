import tempfile
from pathlib import Path

from sayno.engine import Masker
from sayno.scope import Scope
from sayno.vault import Keys, Vault, create_master_key, load_master_key

SCOPE = """
[scope]
domains = ["bankxyz.co.id"]
cidrs = ["10.20.0.0/16"]
people = ["Budi Santoso"]
orgs = ["BankXYZ"]
terms = ["Proyek Garuda"]
[allow]
domains = ["github.com"]
"""


def make_masker(scope_text: str = SCOPE, directory: Path | None = None) -> tuple[Masker, Path]:
    d = directory or Path(tempfile.mkdtemp(prefix="sayno-test-"))
    (d / "scope.toml").write_text(scope_text, encoding="utf-8")
    if not (d / "master.key").exists():
        create_master_key(d / "master.key")
    vault = Vault(d / "vault.db", Keys(load_master_key(d / "master.key")))
    return Masker(Scope.load(d / "scope.toml"), vault), d
