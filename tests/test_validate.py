import io
import os
import shutil
import socket
import stat
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "runner"))
import validate  # noqa: E402


class TestRunnerSecurityAndExtraction(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="erable-runner-test-"))
        self.ext = self.tmp / "extract"
        self.ext.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_extract_zip_safe_handles_goreleaser_dot_entry(self) -> None:
        arc = self.tmp / "carapace.zip"
        with zipfile.ZipFile(arc, "w") as zf:
            zf.writestr(".", b"synthetic-metadata-root")
            zf.writestr("./", b"")
            zf.writestr("carapace.exe", b"MZ-OK")

        validate._extract_zip_safe(arc, self.ext)
        self.assertTrue((self.ext / "carapace.exe").is_file())
        self.assertEqual((self.ext / "carapace.exe").read_bytes(), b"MZ-OK")

    def test_zip_slip_sibling_prefix_rejected(self) -> None:
        sibling = self.tmp / "extract_evil"
        sibling.mkdir(exist_ok=True)
        arc = self.tmp / "slip.zip"
        with zipfile.ZipFile(arc, "w") as zf:
            zf.writestr("../extract_evil/pwn.txt", b"bad")

        with self.assertRaises(ValueError):
            validate._extract_zip_safe(arc, self.ext)

    def test_tar_hardlink_escape_rejected(self) -> None:
        arc = self.tmp / "hardlink.tar"
        with tarfile.open(arc, "w") as tf:
            ti = tarfile.TarInfo("evil_link")
            ti.type = tarfile.LNKTYPE
            ti.linkname = "../../etc/passwd"
            tf.addfile(ti)

        with self.assertRaises(ValueError):
            validate._check_tar_slip(arc, self.ext)

    def test_validate_url_blocks_ssrf_and_imds(self) -> None:
        for bad_url in (
            "file:///etc/passwd",
            "http://example.com/app.zip",
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/app.zip",
            "https://localhost/app.zip",
            "https://bit.ly/evil",
            "https://github.com/org/repo/releases/download/v1/pkg.deb",
        ):
            with self.assertRaises(ValueError, msg=bad_url):
                validate.validate_url_and_domain(bad_url, resolve_dns=False)

        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]):
            with self.assertRaises(ValueError):
                validate.validate_url_and_domain("https://rebind.example.com/app.zip", resolve_dns=True)

        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("140.82.121.4", 443))]):
            validate.validate_url_and_domain("https://github.com/org/repo/releases/download/v1/app.zip", resolve_dns=True)

    def test_sanitized_probe_env_strips_runner_secrets(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "GITHUB_ENV": "/tmp/evil_env",
                "GITHUB_PATH": "/tmp/evil_path",
                "EVENT_PAYLOAD": '{"secret": 1}',
                "INPUT_HOOKS_JSON": "secret",
                "GH_TOKEN": "ghp_secret",
                "PATH": os.environ.get("PATH", ""),
            },
            clear=False,
        ):
            clean = validate._build_sanitized_probe_env()
            self.assertNotIn("GITHUB_ENV", clean)
            self.assertNotIn("GITHUB_PATH", clean)
            self.assertNotIn("EVENT_PAYLOAD", clean)
            self.assertNotIn("INPUT_HOOKS_JSON", clean)
            self.assertNotIn("GH_TOKEN", clean)
            self.assertIn("PATH", clean)
            self.assertEqual(clean.get("CI"), "true")
            self.assertEqual(clean.get("NO_UPDATE_NOTIFIER"), "1")
            self.assertEqual(clean.get("BALENA_CLI_DISABLE_AUTO_UPDATE"), "1")

    def test_nuon_value_escapes_newlines_and_quotes(self) -> None:
        out = validate._nuon_value({"msg": 'line1\n"line2"'})
        self.assertNotIn("\n", out)
        self.assertIn('\\n\\"line2\\"', out)

    def test_verify_windows_pe_arch_rejects_mismatch(self) -> None:
        import struct

        def make_pe(machine: int, name: str) -> Path:
            buf = bytearray(0x100)
            buf[:2] = b"MZ"
            struct.pack_into("<I", buf, 0x3C, 0x80)
            buf[0x80:0x84] = b"PE\x00\x00"
            struct.pack_into("<H", buf, 0x84, machine)
            p = self.tmp / name
            p.write_bytes(bytes(buf))
            return p

        arm_exe = make_pe(0xAA64, "arm.exe")
        x64_exe = make_pe(0x8664, "x64.exe")

        ok_arm_on_x64, err1 = validate.verify_windows_pe_arch(arm_exe, "x86_64-windows")
        self.assertFalse(ok_arm_on_x64)
        self.assertIn("ARM64", err1)

        ok_x64_on_arm, err2 = validate.verify_windows_pe_arch(x64_exe, "aarch64-windows")
        self.assertFalse(ok_x64_on_arm)
        self.assertIn("x86_64", err2)

        self.assertTrue(validate.verify_windows_pe_arch(arm_exe, "aarch64-windows")[0])
        self.assertTrue(validate.verify_windows_pe_arch(x64_exe, "x86_64-windows")[0])

    def test_resolve_linux_unshare_prefix_falls_back_to_sudo(self) -> None:
        class _FakeProc:
            def __init__(self, rc: int) -> None:
                self.returncode = rc

        def fake_which(name: str) -> str | None:
            return f"/usr/bin/{name}" if name in ("unshare", "sudo") else None

        def fake_run(cmd: list[str], **_kw: object) -> _FakeProc:
            if cmd[0] == "sudo":
                return _FakeProc(0)
            return _FakeProc(1)

        with (
            mock.patch("validate.shutil.which", side_effect=fake_which),
            mock.patch.dict(os.environ, {"USER": "runner"}, clear=False),
            mock.patch("validate.subprocess.run", side_effect=fake_run),
        ):
            pref = validate._resolve_linux_unshare_prefix()
        self.assertEqual(pref, ["sudo", "-n", "unshare", "--net", "--", "sudo", "-n", "-u", "runner", "--"])

    def test_extract_zip_safe_handles_file_dir_collision_winerror_183(self) -> None:
        arc = self.tmp / "collision.zip"
        with zipfile.ZipFile(arc, "w") as zf:
            # Simule une entrée de dossier sans slash final / collision fichier vs sous-répertoire
            zi_dir = zipfile.ZipInfo("app")
            zi_dir.external_attr = 0x10  # Attribut DOS répertoire sans '/'
            zf.writestr(zi_dir, b"")
            zf.writestr("sub", b"placeholder")
            zf.writestr("sub/tool.exe", b"MZ-COLLISION-OK")
            zf.writestr("app/main.exe", b"MZ-APP-OK")

        validate._extract_zip_safe(arc, self.ext)
        self.assertTrue((self.ext / "sub" / "tool.exe").is_file())
        self.assertEqual((self.ext / "sub" / "tool.exe").read_bytes(), b"MZ-COLLISION-OK")
        self.assertTrue((self.ext / "app" / "main.exe").is_file())
        self.assertEqual((self.ext / "app" / "main.exe").read_bytes(), b"MZ-APP-OK")

    def test_uncompress_archive_bypasses_elf_and_macho_even_with_archive_type(self) -> None:
        raw_elf = self.tmp / "atmos_linux_amd64"
        raw_elf.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)
        out_dir = self.tmp / "out_elf"
        out_dir.mkdir()
        ok, early = validate._uncompress_archive(
            archive_file=raw_elf,
            extract_dir=out_dir,
            cache_dir=self.tmp,
            tmp_path=self.tmp,
            clean_url_low="https://example.org/atmos_1.235.0_linux_amd64",
            current_system="linux",
            pkg_name="atmos",
            archive_type="tar.gz",
        )
        self.assertTrue(ok and not early)
        self.assertTrue((out_dir / "atmos_1.235.0_linux_amd64").is_file())

    def test_windows_pe_arch_prefers_matching_arch_in_multiarch_archive(self) -> None:
        import struct

        def make_pe(machine: int, path: Path) -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            buf = bytearray(0x100)
            buf[:2] = b"MZ"
            struct.pack_into("<I", buf, 0x3C, 0x80)
            buf[0x80:0x84] = b"PE\x00\x00"
            struct.pack_into("<H", buf, 0x84, machine)
            path.write_bytes(bytes(buf))

        arm_bin = self.ext / "ARM64" / "NanaBox.exe"
        x64_bin = self.ext / "x64" / "NanaBox.exe"
        make_pe(0xAA64, arm_bin)
        make_pe(0x8664, x64_bin)
        matched = [arm_bin, x64_bin]
        matched.sort(key=lambda p: (0 if validate.verify_windows_pe_arch(p, "x86_64-windows")[0] else 1, len(p.parts)))
        self.assertEqual(matched[0], x64_bin)

    def test_link_or_copy_ignores_winerror_123_broken_symlink(self) -> None:
        src_dir = self.tmp / "src_forgit"
        dst_dir = self.tmp / "dst_forgit"
        (src_dir / "bin").mkdir(parents=True)
        good = src_dir / "bin" / "forgit.nu"
        bad = src_dir / "bin" / "git-forgit"
        good.write_text("# ok\n", encoding="utf-8")
        bad.write_text("broken\n", encoding="utf-8")

        orig_copy2 = shutil.copy2

        def fake_copy2(s: str, d: str, *a: object, **kw: object) -> str:
            if str(s).endswith("git-forgit"):
                err = OSError(22, "The filename, directory name, or volume label syntax is incorrect")
                err.winerror = 123  # type: ignore[attr-defined]
                raise err
            return str(orig_copy2(s, d, *a, **kw))

        with (
            mock.patch("validate.os.link", side_effect=OSError("no hardlink")),
            mock.patch("validate.shutil.copy2", side_effect=fake_copy2),
        ):
            shutil.copytree(src_dir, dst_dir, dirs_exist_ok=True, copy_function=validate._link_or_copy, ignore_dangling_symlinks=True)
        self.assertTrue((dst_dir / "bin" / "forgit.nu").is_file())

    def test_run_bounded_command_uses_create_no_window_on_windows(self) -> None:
        if validate.os.name != "nt":
            return
        with mock.patch("validate.subprocess.Popen") as mock_popen:
            proc = mock.MagicMock()
            proc.wait.return_value = None
            proc.returncode = 0
            mock_popen.return_value = proc
            rc, _, _ = validate._run_bounded_command(["C:/tool/app.exe", "--version"], timeout=5)
            self.assertEqual(rc, 0)
            flags = mock_popen.call_args.kwargs["creationflags"]
            create_no_win = getattr(validate.subprocess, "CREATE_NO_WINDOW", 0x08000000)
            detached = getattr(validate.subprocess, "DETACHED_PROCESS", 0x00000008)
            self.assertTrue(flags & create_no_win)
            self.assertFalse(flags & detached)

    def test_enforce_manifest_probes_no_name_error_and_help_rc2(self) -> None:
        import platform

        pkg_dir = self.tmp / "pkg_rc2"
        pkg_dir.mkdir(parents=True)
        (pkg_dir / "package.toml").write_text(
            'name = "demo"\nversion = "1.0.0"\ncategory = "cli"\n',
            encoding="utf-8",
        )
        arch = "aarch64" if platform.machine().lower() in ("arm64", "aarch64") else "x86_64"
        sys_name = platform.system().lower()
        sys_name = "macos" if sys_name == "darwin" else sys_name
        tkey = f"{arch}-{sys_name}"
        (pkg_dir / "targets.toml").write_text(
            f'[targets.{tkey}]\nurl = "https://example.org/demo.zip"\nsha256 = "{"0" * 64}"\nbinary = "demo.exe"\n',
            encoding="utf-8",
        )

        def fake_uncompress(**kwargs: object) -> tuple[bool, bool]:
            ext_dir = Path(str(kwargs["extract_dir"]))
            ext_dir.mkdir(parents=True, exist_ok=True)
            (ext_dir / "demo.exe").write_bytes(b"MZ" + b"\x00" * 64)
            return True, False

        def fake_bounded(cmd: list[str], timeout: int = 45, cwd: object = None, env: object = None) -> tuple[int, str, str]:
            arg = cmd[-1] if cmd else ""
            if arg == "--version":
                return 0, "demo 1.0.0\n", ""
            if arg == "--help":
                return 2, "", "Usage: demo [OPTIONS]\n"
            return 1, "", ""

        with (
            mock.patch.dict(validate.os.environ, {"AUDIT_ENFORCE_MANIFEST_PROBES": "1"}),
            mock.patch("validate.urllib.request.build_opener") as mock_opener,
            mock.patch("validate._uncompress_archive", side_effect=fake_uncompress),
            mock.patch("validate.verify_windows_pe_arch", return_value=(True, "OK")),
            mock.patch("validate._run_bounded_command", side_effect=fake_bounded),
            mock.patch("validate._run_lifecycle_hook", return_value=True),
            mock.patch("validate.hashlib.sha256") as mock_sha,
        ):
            resp = mock.MagicMock()
            resp.__enter__.return_value = resp
            resp.read.side_effect = [b"PK\x03\x04", b""]
            mock_opener.return_value.open.return_value = resp
            mock_sha.return_value.hexdigest.return_value = "0" * 64
            self.assertTrue(validate.run_test_for_current_os(pkg_dir))

    def test_skip_sandbox_probe_works_without_enforce_manifest(self) -> None:
        import platform

        pkg_dir = self.tmp / "pkg_skip"
        pkg_dir.mkdir(parents=True)
        (pkg_dir / "package.toml").write_text(
            'name = "demo-skip"\nversion = "1.0.0"\ncategory = "cli"\n',
            encoding="utf-8",
        )
        arch = "aarch64" if platform.machine().lower() in ("arm64", "aarch64") else "x86_64"
        sys_name = platform.system().lower()
        sys_name = "macos" if sys_name == "darwin" else sys_name
        tkey = f"{arch}-{sys_name}"
        (pkg_dir / "targets.toml").write_text(
            f'[targets.{tkey}]\nurl = "https://example.org/demo.zip"\nsha256 = "{"0" * 64}"\nbinary = "demo.exe"\n',
            encoding="utf-8",
        )

        def fake_uncompress(**kwargs: object) -> tuple[bool, bool]:
            ext_dir = Path(str(kwargs["extract_dir"]))
            ext_dir.mkdir(parents=True, exist_ok=True)
            (ext_dir / "demo.exe").write_bytes(b"MZ" + b"\x00" * 64)
            return True, False

        with (
            mock.patch.dict(validate.os.environ, {"SKIP_SANDBOX_PROBE": "1"}, clear=False),
            mock.patch("validate.urllib.request.build_opener") as mock_opener,
            mock.patch("validate._uncompress_archive", side_effect=fake_uncompress),
            mock.patch("validate.verify_windows_pe_arch", return_value=(True, "OK")),
            mock.patch("validate._run_bounded_command", side_effect=AssertionError("probe must be skipped")),
            mock.patch("validate._run_lifecycle_hook", return_value=True),
            mock.patch("validate.hashlib.sha256") as mock_sha,
        ):
            validate.os.environ.pop("AUDIT_ENFORCE_MANIFEST_PROBES", None)
            resp = mock.MagicMock()
            resp.__enter__.return_value = resp
            resp.read.side_effect = [b"PK\x03\x04", b""]
            mock_opener.return_value.open.return_value = resp
            mock_sha.return_value.hexdigest.return_value = "0" * 64
            self.assertTrue(validate.run_test_for_current_os(pkg_dir))

    def test_disallowed_extensions_includes_core_set(self) -> None:
        required = {".vsix", ".flatpak", ".pkg", ".spdx.json", ".sha256", ".sig", ".asc", ".psm1"}
        self.assertTrue(required.issubset(set(validate.DISALLOWED_ARTIFACT_EXTENSIONS)))


if __name__ == "__main__":
    unittest.main()
