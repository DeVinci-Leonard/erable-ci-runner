#!/usr/bin/env python3
"""
Suite de qualification E2E multi-OS (38 scénarios OK & KO) pour Érable.
Conçue pour tourner en local et dans le job dédié `qualify-e2e` de GitHub Actions
sur les 6 OS/architectures (Windows x64/ARM64, Linux x64/ARM64, macOS ARM64/Intel)
après chaque compilation du trampoline Rust.
"""

from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import http.server
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def detect_platform_id() -> tuple[str, bool, str]:
    """Retourne (platform_id, is_windows, wrong_platform_id)."""
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    if mach in ("amd64", "x86_64"):
        arch = "x86_64"
    elif mach in ("arm64", "aarch64"):
        arch = "aarch64"
    else:
        arch = mach

    if "windows" in sys_name:
        return f"{arch}-windows", True, "x86_64-linux"
    if "darwin" in sys_name:
        return f"{arch}-macos", False, "x86_64-windows"
    return f"{arch}-linux", False, "x86_64-windows"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().lower()


def create_pkg_archive(
    dl_dir: Path,
    name: str,
    version: str,
    stdout_text: str,
    is_windows: bool,
) -> tuple[str, str, str, str]:
    """Crée une archive de binaire/script témoin et retourne (archive_name, archive_type, source, sha256)."""
    if is_windows:
        arc_name = f"{name}-{version}.zip"
        arc_path = dl_dir / arc_name
        src_name = f"{name}.cmd"
        body = f"@echo off\r\necho CWD=%CD% {stdout_text}\r\n"
        with zipfile.ZipFile(arc_path, "w") as zf:
            zf.writestr(src_name, body)
        return arc_name, "zip", src_name, sha256_file(arc_path)

    arc_name = f"{name}-{version}.tar.gz"
    arc_path = dl_dir / arc_name
    src_name = name
    script_bytes = f"#!/bin/sh\necho \"CWD=$PWD {stdout_text}\"\n".encode("utf-8")
    with tarfile.open(arc_path, "w:gz") as tf:
        info = tarfile.TarInfo(name=src_name)
        info.size = len(script_bytes)
        info.mode = 0o755
        import io
        tf.addfile(info, io.BytesIO(script_bytes))
    return arc_name, "tar.gz", src_name, sha256_file(arc_path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Qualification E2E multi-OS Érable (38 scénarios OK/KO).")
    parser.add_argument("--core-dir", required=True, help="Chemin vers le dépôt erable/core")
    parser.add_argument("--nu-bin", required=True, help="Chemin vers le binaire nu / nu.exe")
    parser.add_argument("--trampoline-bin", required=True, help="Chemin vers le binaire trampoline compilé")
    args = parser.parse_args()

    core_dir = Path(args.core_dir).resolve()
    nu_bin = str(Path(args.nu_bin).resolve())
    tramp_src = Path(args.trampoline_bin).resolve()
    engine_nu = str(core_dir / "engine" / "erable.nu")

    sys.path.insert(0, str(core_dir / "scripts" / "ci"))
    from _index_nuon import compute_lf_sha256, render_index_nuon_v2  # type: ignore[import-not-found]

    plat_id, is_win, wrong_plat = detect_platform_id()
    tramp_name = "trampoline.exe" if is_win else "trampoline"
    shim_name = "myjq.exe" if is_win else "myjq"
    print(f"[qualify-e2e] Plateforme détectée : {plat_id} (wrong_os={wrong_plat})")

    results: list[tuple[str, str, str, bool]] = []

    def run_e(cli_args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run([nu_bin, engine_nu, *cli_args], capture_output=True, text=True, env=env, timeout=45)

    def check_ok(label: str, proc: subprocess.CompletedProcess[str], contains: str = "") -> None:
        ok = proc.returncode == 0 and (not contains or contains in proc.stdout)
        detail = f"rc={proc.returncode}"
        if contains and contains not in proc.stdout:
            detail += f" (manque '{contains}')"
        results.append((label, f"rc=0{' + ' + contains if contains else ''}", detail, ok))
        tag = "PASS OK" if ok else "FAIL OK"
        print(f"  [{tag}] {label} ({detail})")
        if not ok:
            print(f"    STDOUT: {proc.stdout[:400]}")
            print(f"    STDERR: {proc.stderr[:400]}")

    def check_ko(label: str, proc: subprocess.CompletedProcess[str]) -> None:
        ok = proc.returncode != 0
        results.append((label, "rc!=0", f"rc={proc.returncode}", ok))
        tag = "PASS KO" if ok else "FAIL KO"
        print(f"  [{tag}] {label} (rc={proc.returncode})")

    # Placer ERABLE_ROOT de test sous $HOME pour respecter le garde-fou anti-LPE
    # (task-verify-erable-root-acls refuse les racines hors $HOME non détenues par root/SYSTEM).
    base_tmp = Path.home() / ".erable_e2e_tmp"
    base_tmp.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="run_", dir=str(base_tmp)) as tmp:
        t = Path(tmp)
        root = t / "erable_root"
        for sub in ("bin", "buckets", "cache", "packages", "tools"):
            (root / sub).mkdir(parents=True)
        tramp_dest = root / "tools" / tramp_name
        shutil.copy2(tramp_src, tramp_dest)
        if not is_win:
            tramp_dest.chmod(0o755)
        env = os.environ.copy()
        env["ERABLE_ROOT"] = str(root)

        srv = t / "srv"
        dl = srv / "dl"
        dl.mkdir(parents=True)

        jq1 = create_pkg_archive(dl, "myjq", "1.0.0", "VER=1.0.0", is_win)
        jq2 = create_pkg_archive(dl, "myjq", "2.0.0", "VER=2.0.0", is_win)
        rg1 = create_pkg_archive(dl, "myrg", "1.0.0", "MYRG=1.0.0", is_win)

        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(srv))
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()

        try:
            sk = Ed25519PrivateKey.generate()
            pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

            def write_pkg(name: str, ver: str, arc: tuple[str, str, str, str], target_plat: str) -> dict[str, str]:
                arc_name, arc_type, src_name, sha = arc
                pdir = srv / "packages" / name[0] / name / "parts"
                pdir.mkdir(parents=True, exist_ok=True)
                pt = f'name = "{name}"\nversion = "{ver}"\ndescription = "Qual {name}"\nlicense = "MIT"\n'
                tt = (
                    f"[targets.{target_plat}]\n"
                    f'url = "http://127.0.0.1:{port}/dl/{arc_name}"\n'
                    f'sha256 = "{sha}"\n'
                    f'archive_type = "{arc_type}"\n'
                    f"[[targets.{target_plat}.binaries]]\n"
                    f'source = "{src_name}"\n'
                    f'alias = "{name}"\n'
                )
                (pdir / "package.toml").write_text(pt, encoding="utf-8", newline="\n")
                (pdir / "targets.toml").write_text(tt, encoding="utf-8", newline="\n")
                return {
                    "parts/package.toml": compute_lf_sha256(pt),
                    "parts/targets.toml": compute_lf_sha256(tt),
                }

            def publish_index(entries: list[dict[str, object]], prev_seq: int) -> None:
                idx = render_index_nuon_v2("qual", entries, prev_sequence_id=prev_seq)
                (srv / "index.nuon").write_text(idx, encoding="utf-8", newline="\n")
                sig_b64 = base64.b64encode(sk.sign(idx.encode("utf-8"))).decode("ascii") + "\n"
                (srv / "index.nuon.sig").write_text(sig_b64, encoding="utf-8", newline="\n")

            m_jq = write_pkg("myjq", "1.0.0", jq1, plat_id)
            m_rg = write_pkg("myrg", "1.0.0", rg1, plat_id)
            m_wrong = write_pkg("wrongos", "1.0.0", rg1, wrong_plat)
            entries: list[dict[str, object]] = [
                {"name": "myjq", "version": "1.0.0", "description": "Qual myjq", "platforms": [plat_id], "manifest_sha256": m_jq},
                {"name": "myrg", "version": "1.0.0", "description": "Qual myrg", "platforms": [plat_id], "manifest_sha256": m_rg},
                {"name": "wrongos", "version": "1.0.0", "description": "Wrong OS", "platforms": [wrong_plat], "manifest_sha256": m_wrong},
            ]
            publish_index(entries, prev_seq=1)

            # 1. Trampoline Ed25519
            check_ok(
                "trampoline __erable_verify_ed25519 valid",
                subprocess.run([str(tramp_dest), "__erable_verify_ed25519", str(srv / "index.nuon"), str(srv / "index.nuon.sig"), pk_hex], capture_output=True, text=True),
            )
            tampered = t / "bad.nuon"
            tampered.write_bytes((srv / "index.nuon").read_bytes() + b"x")
            check_ko(
                "trampoline __erable_verify_ed25519 tampered",
                subprocess.run([str(tramp_dest), "__erable_verify_ed25519", str(tampered), str(srv / "index.nuon.sig"), pk_hex], capture_output=True, text=True),
            )

            # 2. Version, Bucket & Update
            check_ok("version", run_e(["version"], env))
            check_ko("bucket add traversal ../", run_e(["bucket", "add", "../bad", f"http://127.0.0.1:{port}"], env))
            check_ok("bucket add qual", run_e(["bucket", "add", "qual", f"http://127.0.0.1:{port}", "--pubkey", pk_hex, "--api-type", "http"], env))
            check_ok("bucket list", run_e(["bucket", "list"], env))
            check_ko("bucket remove inexistant", run_e(["bucket", "remove", "nope"], env))
            check_ok("update (Ed25519 native)", run_e(["update"], env))
            check_ok("update --offline (cache OK)", run_e(["update", "--offline"], env))

            # 3. Search & Info
            check_ok("search myjq", run_e(["search", "myjq"], env), "myjq")
            check_ok("search wrongos --all", run_e(["search", "wrongos", "--all"], env), "wrongos")
            check_ok("info myjq", run_e(["info", "myjq"], env))
            check_ko("info inexistant", run_e(["info", "does-not-exist"], env))

            # 4. Install (OK & KO) + préservation CWD
            check_ko(f"install mauvais OS ({wrong_plat})", run_e(["install", "wrongos"], env))
            check_ko("install inexistant", run_e(["install", "does-not-exist"], env))
            check_ko("install traversal ../evil", run_e(["install", "../evil"], env))
            check_ko("install override-url sans sha256", run_e(["install", "myjq", "--override-url", f"http://127.0.0.1:{port}/dl/{jq1[0]}"], env))
            check_ko("install override-url mauvais sha256", run_e(["install", "myjq", "--override-url", f"http://127.0.0.1:{port}/dl/{jq1[0]}", "--override-sha256", "0" * 64], env))
            check_ok("install myjq myrg", run_e(["install", "myjq", "myrg"], env))

            sub_cwd = t / "caller_subdir"
            sub_cwd.mkdir()
            shim_path = root / "bin" / shim_name
            if shim_path.exists():
                r_shim = subprocess.run([str(shim_path)], cwd=str(sub_cwd), capture_output=True, text=True)
                cwd_ok = r_shim.returncode == 0 and str(sub_cwd).lower() in r_shim.stdout.lower()
                detail_cwd = r_shim.stdout.strip() or r_shim.stderr.strip()
            else:
                cwd_ok = False
                detail_cwd = f"shim absent: {shim_path}"
            results.append(("trampoline preserve CWD", "CWD=caller_subdir", detail_cwd, cwd_ok))
            print(f"  [{'PASS OK' if cwd_ok else 'FAIL OK'}] trampoline preserve CWD ({detail_cwd})")

            # 5. List, Outdated, Upgrade, Switch, Rollback, Prune
            check_ok("list", run_e(["list"], env))
            m_jq2 = write_pkg("myjq", "2.0.0", jq2, plat_id)
            entries[0] = {"name": "myjq", "version": "2.0.0", "description": "Qual myjq", "platforms": [plat_id], "manifest_sha256": m_jq2}
            publish_index(entries, prev_seq=9999999999)
            check_ok("update v2", run_e(["update"], env))
            check_ok("outdated", run_e(["outdated"], env), "2.0.0")
            check_ko("upgrade inexistant", run_e(["upgrade", "nope"], env))
            check_ok("upgrade myjq -> 2.0.0", run_e(["upgrade", "myjq"], env))
            check_ok("switch myjq 1.0.0", run_e(["switch", "myjq", "1.0.0"], env))
            check_ko("switch version inexistante", run_e(["switch", "myjq", "9.9.9"], env))
            check_ok("rollback myjq -> 2.0.0", run_e(["rollback", "myjq"], env))
            check_ko("prune --keep 0", run_e(["prune", "--keep", "0"], env))
            check_ok("prune --keep 1", run_e(["prune", "myjq", "--keep", "1"], env))
            check_ko("rollback sans N-1", run_e(["rollback", "myjq"], env))

            # 6. Apply, Update-Trampolines, Doctor, Uninstall
            bundle = t / "bundle.toml"
            bundle.write_text('packages = ["myjq", "myrg"]\n', encoding="utf-8")
            check_ok("apply append", run_e(["apply", str(bundle), "--mode", "append"], env))
            check_ok("apply replace", run_e(["apply", str(bundle), "--mode", "replace"], env))
            check_ko("apply inexistant", run_e(["apply", str(t / "missing.toml")], env))
            check_ok("update-trampolines", run_e(["update-trampolines"], env))
            check_ok("doctor", run_e(["doctor"], env))
            check_ko("uninstall '.'", run_e(["uninstall", "."], env))
            check_ko("uninstall '../x'", run_e(["uninstall", "../x"], env))
            check_ko("uninstall inexistant", run_e(["uninstall", "nope"], env))
            check_ok("uninstall myrg", run_e(["uninstall", "myrg"], env))
            check_ok("uninstall myjq", run_e(["uninstall", "myjq"], env))
            check_ok("bucket remove qual", run_e(["bucket", "remove", "qual"], env))
        finally:
            server.shutdown()

    passed = sum(1 for _, _, _, ok in results if ok)
    total = len(results)
    print(f"\n[qualify-e2e] Résultat {plat_id} : {passed}/{total} scénarios réussis.")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if summary_path:
        lines = [
            f"### Qualification E2E Érable — `{plat_id}` ({passed}/{total})",
            "",
            "| Scénario | Attendu | Réel | Statut |",
            "| :--- | :--- | :--- | :---: |",
        ]
        for label, exp, real, ok in results:
            lines.append(f"| {label} | `{exp}` | `{real}` | {'✅' if ok else '❌'} |")
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n\n")

    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
