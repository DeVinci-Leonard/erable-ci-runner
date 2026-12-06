import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "runner"))
import batch_audit  # noqa: E402
import validate  # noqa: E402


class TestBatchAudit(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="erable-batch-test-"))
        for bucket in ("main", "gui", "community", "commercial", "fonts"):
            (self.tmp / bucket / "packages").mkdir(parents=True, exist_ok=True)

        self._make_pkg("main", "bat", ["x86_64-linux", "x86_64-windows"], 'check_version = "bat --version"\ncheck_help = "bat --help"\n')
        self._make_pkg("community", "fd", ["x86_64-linux"], 'check_version = "fd --version"\n')
        self._make_pkg("commercial", "jq", ["aarch64-macos"], "")
        self._make_pkg("commercial", "anydesk", ["x86_64-windows"], "", category="gui")
        self._make_pkg("gui", "gimp", ["x86_64-windows"], "")
        self._make_pkg("fonts", "sarasa", ["x86_64-linux"], "")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_pkg(self, bucket: str, name: str, targets: list[str], verification_toml: str, category: str = "cli") -> None:
        pdir = self.tmp / bucket / "packages" / name[0].lower() / name / "parts"
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "package.toml").write_text(f'name = "{name}"\nversion = "1.0.0"\ncategory = "{category}"\n', encoding="utf-8")
        t_lines = [f'[targets.{tk}]\nurl = "https://example.com/{name}.zip"\nsha256 = "' + "0" * 64 + '"\n' for tk in targets]
        (pdir / "targets.toml").write_text("\n".join(t_lines), encoding="utf-8")
        if verification_toml:
            (pdir / "verification.toml").write_text(verification_toml, encoding="utf-8")

    def test_excludes_gui_and_fonts_strictly(self) -> None:
        buckets = batch_audit.parse_buckets_arg("main,gui,community,fonts,commercial")
        self.assertEqual(buckets, ["main", "community", "commercial"])

        manifest = batch_audit.build_batch_manifest(self.tmp, buckets, "all", offset=0, batch_size=100)
        names = [it["name"] for it in manifest["items"]]
        self.assertEqual(names, ["anydesk", "jq", "fd", "bat"])
        self.assertEqual(manifest["items"][0]["category"], "gui")
        self.assertEqual(manifest["items"][1]["category"], "cli")
        self.assertNotIn("gimp", names)
        self.assertNotIn("sarasa", names)
        self.assertFalse(manifest["has_next"])

    def test_batch_slicing_and_chaining_offset(self) -> None:
        buckets = batch_audit.parse_buckets_arg("main,community,commercial")
        m1 = batch_audit.build_batch_manifest(self.tmp, buckets, "all", offset=0, batch_size=2)
        self.assertEqual(m1["total_packages"], 4)
        self.assertEqual(m1["batch_count"], 2)
        self.assertTrue(m1["has_next"])
        self.assertEqual(m1["next_offset"], 2)

        m2 = batch_audit.build_batch_manifest(self.tmp, buckets, "all", offset=2, batch_size=2)
        self.assertEqual(m2["batch_count"], 2)
        self.assertFalse(m2["has_next"])

    def test_aggregate_returns_nonzero_when_any_failure(self) -> None:
        rep_dir = self.tmp / "reports"
        rep_dir.mkdir()
        (rep_dir / "audit-x86_64-linux.json").write_text(
            json.dumps(
                {
                    "results": [
                        {"bucket": "main", "name": "bat", "version": "1.0", "target_key": "x86_64-linux", "ok": True, "version_ok": True, "help_ok": True, "error": ""},
                        {"bucket": "community", "name": "fd", "version": "1.0", "target_key": "x86_64-linux", "ok": False, "version_ok": True, "help_ok": False, "error": "help KO"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        out_json = self.tmp / "out.json"
        out_md = self.tmp / "out.md"
        passed, failed = batch_audit.aggregate_reports(rep_dir, out_json, out_md)
        self.assertEqual(passed, 1)
        self.assertEqual(failed, 1)
        self.assertIn("community/fd", out_md.read_text(encoding="utf-8"))
        self.assertEqual(batch_audit.main(["aggregate", "--reports-dir", str(rep_dir), "--out-json", str(out_json), "--out-md", str(out_md)]), 1)

    def test_excluded_file_filters_ignored_packages_json(self) -> None:
        ign = self.tmp / "ignored_packages.json"
        ign.write_text(
            json.dumps({
                "packages": {
                    "fd": {"scope": "catalog", "reason": "test"},
                    "rg": {"scope": "sandbox_only", "reason": "external_runtime_dependency"},
                }
            }),
            encoding="utf-8",
        )
        buckets = batch_audit.parse_buckets_arg("main,community,commercial")
        manifest = batch_audit.build_batch_manifest(self.tmp, buckets, "all", offset=0, batch_size=100, excluded_file=ign)
        names = [it["name"] for it in manifest["items"]]
        self.assertNotIn("fd", names)
        self.assertNotIn("rg", names)
        self.assertIn("bat", names)


if __name__ == "__main__":
    unittest.main()
