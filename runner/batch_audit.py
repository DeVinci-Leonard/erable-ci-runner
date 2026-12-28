#!/usr/bin/env python3
"""
Moteur d'audit manuel par batch (100 paquets) pour les dépôts CLI Érable.
Exclut systématiquement 'gui' et 'fonts' et vérifie check_version / check_help
sur chaque runner OS compatible. 100% Python Standard Library.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ALLOWED_BUCKETS: Tuple[str, ...] = ("main", "community", "commercial")
EXCLUDED_BUCKETS: frozenset[str] = frozenset({"gui", "fonts"})

RUNNER_MAP: Dict[str, Tuple[str, str, str]] = {
    "x86_64-linux": ("ubuntu-latest", "linux", "x86_64"),
    "aarch64-linux": ("ubuntu-26.04-arm", "linux", "aarch64"),
    "x86_64-windows": ("windows-latest", "windows", "x86_64"),
    "aarch64-windows": ("windows-11-vs2026-arm", "windows", "aarch64"),
    "aarch64-macos": ("macos-latest", "macos", "aarch64"),
    "x86_64-macos": ("macos-26-intel", "macos", "x86_64"),
}


def parse_buckets_arg(raw_buckets: str) -> List[str]:
    """Filtre les buckets autorisés en excluant strictement 'gui' et 'fonts'."""
    items = [b.strip().lower() for b in re.split(r"[\s,;]+", raw_buckets or "") if b.strip()]
    if not items:
        return list(ALLOWED_BUCKETS)
    selected: List[str] = []
    for item in items:
        if item in EXCLUDED_BUCKETS:
            print(f"[batch-audit] Bucket '{item}' ignoré (gui et fonts sont exclus).", file=sys.stderr)
            continue
        if item in ALLOWED_BUCKETS and item not in selected:
            selected.append(item)
    return selected


def parse_packages_filter(raw_packages: str) -> Optional[List[str]]:
    """Retourne None pour 'all', ou une liste normalisée de filtres ('pkg' ou 'bucket/pkg')."""
    raw = (raw_packages or "all").strip()
    if not raw or raw.lower() == "all":
        return None
    tokens = [t.strip().lower() for t in re.split(r"[\s,;]+", raw) if t.strip()]
    if not tokens or "all" in tokens:
        return None
    return tokens


def load_excluded_names(excluded_file: Optional[Path]) -> set[str]:
    """Charge les noms de paquets exclus depuis ignored_packages.json ou excluded_packages.toml."""
    if excluded_file is None or not excluded_file.is_file():
        return set()
    try:
        raw_txt = excluded_file.read_text(encoding="utf-8")
        if excluded_file.suffix.lower() == ".json":
            pkgs = json.loads(raw_txt).get("packages", {})
            return {str(k).strip().lower() for k in pkgs.keys() if str(k).strip()} if isinstance(pkgs, dict) else set()
        pkgs_toml = tomllib.loads(raw_txt).get("excluded", {}).get("packages", [])
        return {str(x).strip().lower() for x in pkgs_toml if str(x).strip()}
    except Exception:
        return set()


def discover_packages(
    buckets_dir: Path,
    buckets: List[str],
    packages_filter: Optional[List[str]],
    excluded_names: Optional[set[str]] = None,
) -> List[Dict[str, Any]]:
    """Découvre et trie de manière déterministe les paquets compatibles des buckets autorisés."""
    excl = excluded_names or set()
    entries: List[Dict[str, Any]] = []
    for bucket in buckets:
        if bucket in EXCLUDED_BUCKETS:
            continue
        pkg_root = buckets_dir / bucket / "packages"
        if not pkg_root.is_dir():
            continue
        for pkg_toml in sorted(pkg_root.glob("*/*/parts/package.toml")):
            pkg_dir = pkg_toml.parent.parent
            pkg_name = pkg_dir.name
            if pkg_name.lower() in excl:
                continue
            rel_key = f"{bucket}/{pkg_name}".lower()
            if packages_filter is not None:
                if pkg_name.lower() not in packages_filter and rel_key not in packages_filter:
                    continue

            targets_file = pkg_dir / "parts" / "targets.toml"
            if not targets_file.is_file():
                continue
            try:
                t_doc = tomllib.loads(targets_file.read_text(encoding="utf-8")).get("targets", {})
                p_doc = tomllib.loads(pkg_toml.read_text(encoding="utf-8"))
                pkg_meta = p_doc.get("package", p_doc)
            except Exception as exc:
                print(f"[WARN] Manifeste ignoré ({pkg_dir}): {exc}", file=sys.stderr)
                continue

            if not isinstance(t_doc, dict):
                continue
            targets = [str(k).strip() for k in t_doc.keys() if str(k).strip() in RUNNER_MAP]
            if not targets:
                continue

            ver_file = pkg_dir / "parts" / "verification.toml"
            chk_version = ""
            chk_help = ""
            if ver_file.is_file():
                try:
                    v_doc = tomllib.loads(ver_file.read_text(encoding="utf-8"))
                    chk_version = str(v_doc.get("check_version") or "").strip()
                    chk_help = str(v_doc.get("check_help") or "").strip()
                except Exception as exc:
                    print(f"[WARN] verification.toml invalide ({ver_file}): {exc}", file=sys.stderr)

            entries.append(
                {
                    "bucket": bucket,
                    "name": pkg_name,
                    "version": str(pkg_meta.get("version") or "latest"),
                    "category": str(pkg_meta.get("category") or "cli").strip().lower(),
                    "rel_path": str(pkg_dir.relative_to(buckets_dir).as_posix()),
                    "targets": targets,
                    "check_version": chk_version,
                    "check_help": chk_help,
                }
            )
    entries.sort(key=lambda item: (item["bucket"], item["name"].lower()))
    return entries


def build_batch_manifest(
    buckets_dir: Path,
    buckets: List[str],
    packages_raw: str,
    offset: int,
    batch_size: int,
    excluded_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """Construit le manifeste de lot borné [offset : offset + batch_size] et la matrice OS."""
    clamped_size = max(1, min(int(batch_size), 100))
    safe_offset = max(0, int(offset))
    pkg_filter = parse_packages_filter(packages_raw)
    excluded_names = load_excluded_names(excluded_file)
    audit_skip_file = Path(__file__).with_name("audit_skip_packages.json")
    if audit_skip_file.is_file():
        excluded_names |= load_excluded_names(audit_skip_file)
    all_entries = discover_packages(buckets_dir, buckets, pkg_filter, excluded_names=excluded_names)
    total = len(all_entries)
    batch_items = all_entries[safe_offset : safe_offset + clamped_size]
    next_offset = safe_offset + clamped_size
    has_next = next_offset < total

    needed_targets: List[str] = []
    for item in batch_items:
        for tk in item["targets"]:
            if tk not in needed_targets:
                needed_targets.append(tk)

    matrix_include = [
        {
            "os": RUNNER_MAP[tk][0],
            "os-name": RUNNER_MAP[tk][1],
            "arch": RUNNER_MAP[tk][2],
            "target_key": tk,
        }
        for tk in RUNNER_MAP
        if tk in needed_targets
    ]
    return {
        "buckets": buckets,
        "packages_input": packages_raw,
        "offset": safe_offset,
        "batch_size": clamped_size,
        "total_packages": total,
        "batch_count": len(batch_items),
        "has_next": has_next,
        "next_offset": next_offset if has_next else safe_offset,
        "matrix": {"include": matrix_include},
        "items": batch_items,
    }


def run_os_batch(
    manifest_path: Path,
    buckets_dir: Path,
    target_key: str,
    validate_script: Path,
    out_report: Path,
    per_pkg_timeout: int = 360,
) -> Dict[str, Any]:
    """Exécute tous les paquets compatibles avec target_key sans stopper sur échec."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    items = [it for it in manifest.get("items", []) if target_key in it.get("targets", [])]
    results: List[Dict[str, Any]] = []

    for idx, item in enumerate(items, 1):
        pkg_dir = buckets_dir / item["rel_path"]
        pkg_id = f"{item['bucket']}/{item['name']}"
        print(f"\n[{idx}/{len(items)}] Audit {pkg_id} v{item['version']} sur {target_key}...")

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
            res_json_path = Path(tf.name)

        env = dict(os.environ)
        env["PACKAGE_NAME"] = item["name"]
        env["PACKAGE_VERSION"] = item["version"]
        env["PACKAGE_CATEGORY"] = item.get("category", "cli")
        env["TARGET_KEY"] = target_key
        env["AUDIT_ENFORCE_MANIFEST_PROBES"] = "1"
        env["AUDIT_CHECK_VERSION"] = item.get("check_version", "")
        env["AUDIT_CHECK_HELP"] = item.get("check_help", "")
        env["AUDIT_RESULT_JSON"] = str(res_json_path)

        ok = False
        probe_detail: Dict[str, Any] = {}
        err_summary = ""
        try:
            proc = subprocess.run(
                [sys.executable, str(validate_script), str(pkg_dir)],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=per_pkg_timeout,
            )
            ok = proc.returncode == 0
            if res_json_path.is_file():
                try:
                    probe_detail = json.loads(res_json_path.read_text(encoding="utf-8"))
                except Exception:
                    probe_detail = {}
            if not ok:
                err_summary = str(probe_detail.get("error") or proc.stderr.strip() or proc.stdout.strip())[-500:]
        except subprocess.TimeoutExpired:
            ok = False
            err_summary = f"Timeout global ({per_pkg_timeout}s) dépassé sur {target_key}"
        finally:
            res_json_path.unlink(missing_ok=True)

        results.append(
            {
                "bucket": item["bucket"],
                "name": item["name"],
                "version": item["version"],
                "target_key": target_key,
                "ok": ok,
                "version_ok": probe_detail.get("version_ok"),
                "help_ok": probe_detail.get("help_ok"),
                "error": err_summary,
            }
        )
        print(f"  -> {pkg_id} ({target_key}): {'OK' if ok else 'KO: ' + err_summary[:140]}")

    payload = {
        "target_key": target_key,
        "offset": manifest.get("offset", 0),
        "batch_size": manifest.get("batch_size", 100),
        "total_tested": len(results),
        "passed": sum(1 for r in results if r["ok"]),
        "failed": sum(1 for r in results if not r["ok"]),
        "results": results,
    }
    out_report.parent.mkdir(parents=True, exist_ok=True)
    out_report.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return payload


def aggregate_reports(reports_dir: Path, out_json: Path, out_md: Path) -> Tuple[int, int]:
    """Consolide les rapports OS, ne liste que les échecs dans le rapport Markdown et retourne (passed, failed)."""
    all_results: List[Dict[str, Any]] = []
    for rep_file in sorted(reports_dir.rglob("audit-*.json")):
        try:
            data = json.loads(rep_file.read_text(encoding="utf-8"))
            all_results.extend(data.get("results", []))
        except Exception as exc:
            all_results.append(
                {
                    "bucket": "meta",
                    "name": rep_file.name,
                    "version": "-",
                    "target_key": "unknown",
                    "ok": False,
                    "version_ok": None,
                    "help_ok": None,
                    "error": f"Rapport illisible: {exc}",
                }
            )

    failures = [r for r in all_results if not r.get("ok")]
    passed = len(all_results) - len(failures)
    consolidated = {
        "total_checks": len(all_results),
        "passed": passed,
        "failed": len(failures),
        "failures": failures,
    }
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(consolidated, indent=2, ensure_ascii=False), encoding="utf-8")

    lines = [
        "# Rapport d'Audit Batch Érable",
        "",
        f"- **Vérifications exécutées** : `{len(all_results)}`",
        f"- **Réussies** : `{passed}`",
        f"- **En échec** : `{len(failures)}`",
        "",
    ]
    if failures:
        lines.extend(
            [
                "## Échecs détectés",
                "",
                "| Paquet | Version | Cible OS | Version OK | Help OK | Erreur |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in failures:
            err_clean = str(f.get("error") or "").replace("\n", " ").replace("|", "/")[:200]
            lines.append(
                f"| `{f['bucket']}/{f['name']}` | `{f['version']}` | `{f['target_key']}` | "
                f"`{f.get('version_ok')}` | `{f.get('help_ok')}` | {err_clean} |"
            )
    else:
        lines.append("Aucun échec détecté sur ce lot.")

    md_text = "\n".join(lines) + "\n"
    out_md.write_text(md_text, encoding="utf-8")

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(md_text)

    return passed, len(failures)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Orchestrateur d'audit batch Érable (lots de 100 paquets)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_res = sub.add_parser("resolve")
    p_res.add_argument("--buckets-dir", required=True, type=Path)
    p_res.add_argument("--buckets", default="main,community,commercial")
    p_res.add_argument("--packages", default="all")
    p_res.add_argument("--offset", type=int, default=0)
    p_res.add_argument("--batch-size", type=int, default=100)
    p_res.add_argument("--excluded-file", type=Path, default=None)
    p_res.add_argument("--out", required=True, type=Path)

    p_run = sub.add_parser("run-os")
    p_run.add_argument("--manifest", required=True, type=Path)
    p_run.add_argument("--buckets-dir", required=True, type=Path)
    p_run.add_argument("--target-key", required=True)
    p_run.add_argument("--validate-script", required=True, type=Path)
    p_run.add_argument("--out", required=True, type=Path)

    p_agg = sub.add_parser("aggregate")
    p_agg.add_argument("--reports-dir", required=True, type=Path)
    p_agg.add_argument("--out-json", required=True, type=Path)
    p_agg.add_argument("--out-md", required=True, type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "resolve":
        buckets = parse_buckets_arg(args.buckets)
        manifest = build_batch_manifest(args.buckets_dir, buckets, args.packages, args.offset, args.batch_size, excluded_file=args.excluded_file)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        gh_out = os.environ.get("GITHUB_OUTPUT", "").strip()
        if gh_out:
            with open(gh_out, "a", encoding="utf-8") as fh:
                fh.write(f"total_packages={manifest['total_packages']}\n")
                fh.write(f"batch_count={manifest['batch_count']}\n")
                fh.write(f"has_next={'true' if manifest['has_next'] else 'false'}\n")
                fh.write(f"next_offset={manifest['next_offset']}\n")
                fh.write(f"matrix_json={json.dumps(manifest['matrix'])}\n")
                fh.write(f"buckets_csv={','.join(buckets)}\n")
        print(
            f"[batch-audit] Résolu {manifest['batch_count']} paquets (offset={manifest['offset']}/{manifest['total_packages']}, "
            f"has_next={manifest['has_next']}, targets={len(manifest['matrix']['include'])})"
        )
        return 0

    if args.cmd == "run-os":
        run_os_batch(args.manifest, args.buckets_dir, args.target_key, args.validate_script, args.out)
        return 0

    if args.cmd == "aggregate":
        passed, failed = aggregate_reports(args.reports_dir, args.out_json, args.out_md)
        print(f"[batch-audit] Bilan consolidé : passed={passed}, failed={failed}")
        return 1 if failed > 0 else 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
