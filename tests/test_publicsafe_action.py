from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "publicsafe_action.py"
SPEC = importlib.util.spec_from_file_location("publicsafe_action", SCRIPT)
publicsafe = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = publicsafe
SPEC.loader.exec_module(publicsafe)


class PublicsafeActionTests(unittest.TestCase):
    def test_clean_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_clean_repo(root)

            self.assertEqual([], publicsafe.audit(root))

    def test_missing_gitignore_entry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_clean_repo(root)
            (root / ".gitignore").write_text("node_modules/\n", encoding="utf-8")

            findings = publicsafe.audit(root)
            self.assertTrue(any("missing entry: dist/" in finding.message for finding in findings))

    def test_env_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_clean_repo(root)
            (root / ".env.local").write_text("placeholder", encoding="utf-8")

            findings = publicsafe.audit(root)
            self.assertTrue(any(".env.local" == finding.path for finding in findings))

    def test_secret_shape_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_clean_repo(root)
            (root / "demo.txt").write_text("sk-" + ("a" * 24), encoding="utf-8")

            findings = publicsafe.audit(root)
            self.assertTrue(any("secret-shaped" in finding.message for finding in findings))

    def test_cli_returns_nonzero_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            completed = subprocess.run([sys.executable, str(SCRIPT), directory], capture_output=True, text=True, check=False)

        self.assertNotEqual(0, completed.returncode)
        self.assertIn("failed", completed.stdout)


def write_clean_repo(root: Path) -> None:
    (root / ".gitignore").write_text("\n".join(publicsafe.REQUIRED_GITIGNORE) + "\n", encoding="utf-8")
    (root / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (root / "SECURITY.md").write_text("# Security Policy\n", encoding="utf-8")
    (root / "README.md").write_text(
        "\n".join(
            [
                "# demo",
                "## Privacy",
                "## Security",
                "## No telemetry",
                "## Local-only behavior",
                "## What files are generated",
                "## Safe usage before running in a real repo",
                "",
            ]
        ),
        encoding="utf-8",
    )


if __name__ == "__main__":
    unittest.main()

