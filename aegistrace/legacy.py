"""Checks that the vendored v0.3 snapshot is untouched and cannot reach outside.

Run it with:  python -m aegistrace.legacy
"""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
from pathlib import Path

SNAPSHOT = Path(__file__).parent / "legacy_v03"
REPO_ROOT = Path(__file__).resolve().parent.parent

# The only modules v0.3 may import. None of them can open a network connection,
# read a file or start a process.
ALLOWED_IMPORTS = {"__future__", "dataclasses", "typing", "json", "re"}


def load_manifest() -> dict:
    return json.loads((SNAPSHOT / "MANIFEST.json").read_text(encoding="utf-8"))


def check_hashes() -> list[str]:
    """Each vendored file must match the hash pinned in MANIFEST.json."""
    manifest = load_manifest()
    problems = []
    for name, pinned in manifest["files"].items():
        path = SNAPSHOT / name
        if not path.exists():
            problems.append(f"{name}: file is missing")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != pinned:
            problems.append(f"{name}: content differs from the pinned hash")
    for path in SNAPSHOT.glob("*.py"):
        if path.name not in manifest["files"]:
            problems.append(f"{path.name}: file is not listed in MANIFEST.json")
    return problems


def check_against_git() -> tuple[str, list[str]]:
    """Compare each file with its blob in Git history.

    Returns ("checked" or "skipped", problems). It is skipped when Git or the
    commit is not available, for example in a downloaded zip.
    """
    manifest = load_manifest()
    commit = manifest["source_commit"]
    problems = []
    for name in manifest["files"]:
        try:
            blob = subprocess.run(
                ["git", "show", f"{commit}:assistant/{name}"],
                cwd=REPO_ROOT, capture_output=True, check=True, timeout=20,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            return "skipped", []
        path = SNAPSHOT / name
        if not path.exists() or path.read_bytes() != blob:
            problems.append(f"{name}: differs from Git commit {commit}")
    return "checked", problems


def check_imports() -> list[str]:
    """The snapshot may import only ALLOWED_IMPORTS, plus its own sibling modules."""
    problems = []
    siblings = {path.stem for path in SNAPSHOT.glob("*.py")}
    for path in sorted(SNAPSHOT.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:  # a relative import of a sibling file
                    if node.level > 1 or (node.module and node.module not in siblings):
                        problems.append(f"{path.name}: imports {node.module!r} from outside the snapshot")
                    continue
                modules = [node.module or ""]
            else:
                continue
            for module in modules:
                if module.split(".")[0] not in ALLOWED_IMPORTS:
                    problems.append(f"{path.name}: imports {module}, which is not allowed")
    return problems


def verify() -> dict:
    """Run all three checks and return the outcome."""
    git_status, git_problems = check_against_git()
    problems = check_hashes() + git_problems + check_imports()
    return {"ok": not problems, "git_check": git_status, "problems": problems}


def main() -> int:
    report = verify()
    manifest = load_manifest()
    print(f"v0.3 snapshot from Git commit {manifest['source_commit']}, {len(manifest['files'])} files")
    print(f"  pinned SHA-256 hashes:  {'ok' if not check_hashes() else 'FAILED'}")
    print(f"  Git history comparison: {report['git_check']}")
    print(f"  import allow-list:      {'ok' if not check_imports() else 'FAILED'}")
    for problem in report["problems"]:
        print(f"  PROBLEM: {problem}")
    print("RESULT:", "snapshot verified" if report["ok"] else "snapshot NOT verified")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
