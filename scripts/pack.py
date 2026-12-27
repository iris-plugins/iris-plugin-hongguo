#!/usr/bin/env python3
"""Deterministic Stored-ZIP packager for Iris protocol-2 plugins.

Produces `dist/<id>-v<version>.irisplugin`, `dist/SHA256SUMS`, and optional
unpacked `--dev-dir` output matching Iris host validation invariants.
Zero third-party dependencies (Python 3.9+ standard library only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

try:
    import tomllib
except ImportError:  # Python < 3.11 (e.g. macOS CommandLineTools Python 3.9)
    tomllib = None

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parent.parent

PROTOCOL_VERSION = 2
ABI_VERSION = 2
MESSAGE_LIMIT = 64 * 1024
WASM_LIMIT = 16 * 1024 * 1024
EXPANDED_LIMIT = 64 * 1024 * 1024
PACKAGE_LIMIT = 32 * 1024 * 1024
ENTRY_LIMIT = 1024
WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"
ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)

KNOWN_CAPABILITIES = frozenset({
    "read_state",
    "control_playback",
    "media_source",
    "url_resolver",
    "media_enhance",
    "annotations",
    "secrets",
    "notifications",
    "ui_sidebar",
    "ui_status",
    "ui_overlay",
    "ui_toolbar",
    "ui_modal",
    "ui_theme",
    "net_http",
    "net_ws",
    "net_tcp",
})

_RESERVED_STEMS = frozenset({"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"})


def _is_windows_reserved_stem(stem: str) -> bool:
    upper = stem.upper()
    if upper in _RESERVED_STEMS:
        return True
    return len(upper) == 4 and upper[:3] in ("COM", "LPT") and upper[3].isdigit()


def validate_plugin_id(plugin_id: str) -> None:
    if not isinstance(plugin_id, str) or not plugin_id:
        raise ValueError("plugin id must be a non-empty string")
    if len(plugin_id) > 64 or not plugin_id.isascii():
        raise ValueError(f"invalid plugin id {plugin_id!r}: must be <= 64 ASCII characters")
    if not (plugin_id[0].isalnum() and plugin_id[-1].isalnum()):
        raise ValueError(f"invalid plugin id {plugin_id!r}: must start and end with ASCII alphanumeric")
    if ".." in plugin_id:
        raise ValueError(f"invalid plugin id {plugin_id!r}: must not contain '..'")
    if not all(ch.isalnum() or ch in "._-" for ch in plugin_id):
        raise ValueError(f"invalid plugin id {plugin_id!r}: allowed characters are [A-Za-z0-9._-]")
    if any(_is_windows_reserved_stem(seg) for seg in plugin_id.split(".")):
        raise ValueError(f"invalid plugin id {plugin_id!r}: contains Windows reserved device name")
    if plugin_id.lower().startswith("iris."):
        raise ValueError(f"plugin id {plugin_id!r} uses reserved official namespace 'iris.*'")


def validate_archive_path(name: str) -> None:
    if not name or len(name) > 240 or not name.isascii():
        raise ValueError(f"invalid archive path {name!r}")
    if "\\" in name or name.startswith("/"):
        raise ValueError(f"invalid archive path {name!r}")
    trimmed = name.rstrip("/")
    if not trimmed:
        raise ValueError(f"invalid archive path {name!r}")
    for part in trimmed.split("/"):
        stem = part.split(".", 1)[0]
        if (
            not part
            or part in (".", "..")
            or part.endswith(".")
            or not all(ch.isalnum() or ch in "._-" for ch in part)
            or _is_windows_reserved_stem(stem)
        ):
            raise ValueError(f"invalid archive path segment in {name!r}")
    if name != "plugin.json" and name != "plugin.wasm" and not name.startswith("assets/"):
        raise ValueError(
            f"unsupported archive entry path {name!r} (only plugin.json, plugin.wasm, assets/* allowed)"
        )


def validate_manifest(manifest: dict) -> None:
    if not isinstance(manifest, dict):
        raise ValueError("plugin.json must be a JSON object")
    if manifest.get("protocol") != PROTOCOL_VERSION or manifest.get("abi") != ABI_VERSION:
        raise ValueError(f"manifest must declare protocol={PROTOCOL_VERSION} and abi={ABI_VERSION}")
    validate_plugin_id(manifest.get("id", ""))
    name = manifest.get("name")
    if not isinstance(name, str) or not name.strip() or len(name.encode("utf-8")) > 256:
        raise ValueError("manifest 'name' must be a non-empty string (<= 256 UTF-8 bytes)")
    if any(ord(ch) < 32 for ch in name):
        raise ValueError("manifest 'name' must be a single line without control characters")
    for field in ("version", "api_version"):
        if not re.fullmatch(r"0\.0\.(?:0|[1-9][0-9]*)", str(manifest.get(field, ""))):
            raise ValueError(f"{field} must remain below 0.1.0 unless explicitly authorized")
    version = manifest.get("version")
    if not isinstance(version, str) or not version.strip() or len(version.encode("utf-8")) > 64:
        raise ValueError("manifest 'version' must be a non-empty string (<= 64 UTF-8 bytes)")
    if any(ord(ch) < 32 for ch in version):
        raise ValueError("manifest 'version' must not contain control characters")
    entry = manifest.get("entry")
    if entry is not None and entry != "plugin.wasm":
        raise ValueError(f"manifest 'entry' must be null or 'plugin.wasm', got {entry!r}")
    if entry is None and not (manifest.get("theme") or manifest.get("preset")):
        raise ValueError("declarative manifest (entry: null) must define 'theme' or 'preset'")
    if "chrome" in manifest:
        raise ValueError("manifest 'chrome' field has been retired")
    permissions = manifest.get("permissions", [])
    if not isinstance(permissions, list) or not all(isinstance(p, str) for p in permissions):
        raise ValueError("manifest 'permissions' must be a list of capability strings")
    if len(set(permissions)) != len(permissions):
        raise ValueError("manifest 'permissions' contains duplicate entries")
    unknown = sorted(set(permissions) - KNOWN_CAPABILITIES)
    if unknown:
        raise ValueError(f"manifest declares unknown permissions: {unknown}")


def canonical_manifest_bytes(manifest: dict) -> bytes:
    data = (
        json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")
    if len(data) > MESSAGE_LIMIT:
        raise ValueError(f"plugin.json exceeds MESSAGE_LIMIT ({MESSAGE_LIMIT} bytes)")
    return data


def _collect_assets(
    plugin_dir: Path,
    seen_lower: set[str],
    total_bytes: int,
    entry_count: int,
) -> tuple[dict[str, bytes], int, int]:
    assets_dir = plugin_dir / "assets"
    if not assets_dir.exists() and not assets_dir.is_symlink():
        return {}, total_bytes, entry_count
    if assets_dir.is_symlink():
        raise ValueError("assets/ must not be a symlink")
    if not assets_dir.is_dir():
        raise ValueError("assets must be a directory")

    collected: dict[str, bytes] = {}

    def walk(current: Path, rel_prefix: str, depth: int) -> None:
        nonlocal total_bytes, entry_count
        if depth > 16:
            raise ValueError("assets/ nesting depth exceeds limit (16)")
        with os.scandir(current) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            entry_count += 1
            if entry_count > ENTRY_LIMIT:
                raise ValueError(f"package entry count exceeds ENTRY_LIMIT ({ENTRY_LIMIT})")
            rel = f"{rel_prefix}/{entry.name}"
            validate_archive_path(rel)
            folded = rel.lower()
            if folded in seen_lower:
                raise ValueError(f"case-insensitive duplicate archive entry: {rel!r}")
            seen_lower.add(folded)
            entry_path = Path(entry.path)
            if entry.is_symlink():
                raise ValueError(f"symlink rejected in package assets: {rel!r}")
            if entry.is_dir(follow_symlinks=False):
                walk(entry_path, rel, depth + 1)
            elif entry.is_file(follow_symlinks=False):
                data = entry_path.read_bytes()
                total_bytes += len(data)
                if total_bytes > EXPANDED_LIMIT:
                    raise ValueError(
                        f"expanded package size exceeds EXPANDED_LIMIT ({EXPANDED_LIMIT} bytes)"
                    )
                collected[rel] = data
            else:
                raise ValueError(f"unsupported filesystem object in assets: {rel!r}")

    walk(assets_dir, "assets", 1)
    return collected, total_bytes, entry_count


def _parse_cargo_lib_name_fallback(text: str) -> str:
    section = ""
    lib_name: str | None = None
    pkg_name: str | None = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        m = re.match(r'^name\s*=\s*"([^"]+)"\s*$', line)
        if m:
            if section == "lib" and lib_name is None:
                lib_name = m.group(1)
            elif section == "package" and pkg_name is None:
                pkg_name = m.group(1)
    chosen = (lib_name or pkg_name or "").strip()
    if not chosen:
        raise ValueError("Cargo.toml missing [package].name")
    return chosen.replace("-", "_")


def _cargo_lib_name(plugin_dir: Path) -> str:
    cargo_toml = plugin_dir / "Cargo.toml"
    if cargo_toml.is_symlink() or not cargo_toml.is_file():
        raise FileNotFoundError(f"missing Cargo.toml in {plugin_dir}")
    text = cargo_toml.read_text(encoding="utf-8")
    if tomllib is None:
        return _parse_cargo_lib_name_fallback(text)
    data = tomllib.loads(text)
    lib_name = data.get("lib", {}).get("name")
    if isinstance(lib_name, str) and lib_name.strip():
        return lib_name.strip().replace("-", "_")
    pkg_name = data.get("package", {}).get("name")
    if not isinstance(pkg_name, str) or not pkg_name.strip():
        raise ValueError(f"{cargo_toml} missing [package].name")
    return pkg_name.strip().replace("-", "_")


def _resolve_cargo_target_dir(plugin_dir: Path) -> Path:
    env_target = os.environ.get("CARGO_TARGET_DIR", "").strip()
    if env_target:
        p = Path(env_target)
        return p if p.is_absolute() else (plugin_dir / p)
    return plugin_dir / "target"


def _cargo_package_version(plugin_dir: Path) -> str:
    cargo_toml = plugin_dir / "Cargo.toml"
    if cargo_toml.is_symlink() or not cargo_toml.is_file():
        raise FileNotFoundError(f"missing Cargo.toml in {plugin_dir}")
    text = cargo_toml.read_text(encoding="utf-8")
    if tomllib is not None:
        ver = tomllib.loads(text).get("package", {}).get("version")
        if isinstance(ver, str) and ver.strip():
            return ver.strip()
    in_pkg = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("[") and line.endswith("]"):
            in_pkg = line == "[package]"
            continue
        if in_pkg:
            m = re.match(r'^version\s*=\s*"([^"]+)"\s*$', line)
            if m:
                return m.group(1).strip()
    raise ValueError(f"{cargo_toml} missing [package].version")


def _build_remap_rustflags(plugin_dir: Path, env: dict[str, str]) -> str:
    mappings: list[tuple[Path, str]] = [(plugin_dir.resolve(), "/plugin")]
    cargo_home = Path(env.get("CARGO_HOME", str(Path.home() / ".cargo"))).resolve()
    mappings.append((cargo_home, "/cargo"))
    reg_src = cargo_home / "registry" / "src"
    if reg_src.is_dir():
        for child in sorted(reg_src.iterdir()):
            if child.is_dir():
                mappings.append((child, "/cargo/deps"))
    git_checkouts = cargo_home / "git" / "checkouts"
    if git_checkouts.is_dir():
        mappings.append((git_checkouts, "/cargo/git"))
    rustup_home = Path(env.get("RUSTUP_HOME", str(Path.home() / ".rustup"))).resolve()
    mappings.append((rustup_home, "/rustup"))
    try:
        sysroot = subprocess.check_output(
            ["rustc", "--print", "sysroot"],
            cwd=plugin_dir,
            env=env,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        if sysroot:
            mappings.append((Path(sysroot).resolve(), "/rustc"))
    except (OSError, subprocess.CalledProcessError):
        pass
    seen: set[str] = set()
    flags: list[str] = []
    for src_path, dst_path in mappings:
        key = str(src_path)
        if key in seen:
            continue
        seen.add(key)
        flags.append(f"--remap-path-prefix={key}={dst_path}")
    existing = env.get("RUSTFLAGS", "").strip()
    return (existing + " " + " ".join(flags)).strip()


def _compile_wasm_to_dir(
    plugin_dir: Path,
    target_dir: Path,
    *,
    release: bool,
    locked: bool,
) -> bytes:
    profile_dir = "release" if release else "debug"
    lib_name = _cargo_lib_name(plugin_dir)
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = _build_remap_rustflags(plugin_dir, env)
    cmd = ["cargo", "build", "--target", "wasm32-unknown-unknown"]
    if release:
        cmd.append("--release")
    if locked:
        cmd.append("--locked")
    subprocess.run(cmd, cwd=plugin_dir, env=env, check=True)
    candidate = target_dir / "wasm32-unknown-unknown" / profile_dir / f"{lib_name}.wasm"
    if candidate.is_symlink() or not candidate.is_file():
        raise FileNotFoundError(f"expected compiled Wasm at {candidate}")
    return candidate.read_bytes()


def _build_or_find_wasm(
    plugin_dir: Path,
    *,
    release: bool,
    no_build: bool,
    locked: bool = False,
    verify_reproducible: bool = False,
) -> bytes:
    profile_dir = "release" if release else "debug"
    direct_wasm = plugin_dir / "plugin.wasm"
    if no_build:
        if direct_wasm.is_symlink():
            raise ValueError("plugin.wasm must not be a symlink")
        if direct_wasm.is_file():
            return direct_wasm.read_bytes()
        lib_name = _cargo_lib_name(plugin_dir)
        candidate = (
            _resolve_cargo_target_dir(plugin_dir)
            / "wasm32-unknown-unknown"
            / profile_dir
            / f"{lib_name}.wasm"
        )
        if candidate.is_symlink():
            raise ValueError(f"{candidate} must not be a symlink")
        if not candidate.is_file():
            raise FileNotFoundError(f"built Wasm not found at {direct_wasm} or {candidate}")
        return candidate.read_bytes()

    if verify_reproducible:
        with tempfile.TemporaryDirectory(prefix="irisplugin-repro-") as tmp_root:
            tmp = Path(tmp_root)
            wasm_a = _compile_wasm_to_dir(
                plugin_dir, tmp / "target-a", release=release, locked=locked
            )
            wasm_b = _compile_wasm_to_dir(
                plugin_dir, tmp / "target-b", release=release, locked=locked
            )
            digest_a = hashlib.sha256(wasm_a).hexdigest()
            digest_b = hashlib.sha256(wasm_b).hexdigest()
            if digest_a != digest_b:
                raise RuntimeError(
                    f"non-reproducible Wasm build detected: {digest_a} != {digest_b}"
                )
            return wasm_a

    return _compile_wasm_to_dir(
        plugin_dir,
        _resolve_cargo_target_dir(plugin_dir),
        release=release,
        locked=locked,
    )


def _check_prefix_collisions(names: list[str]) -> None:
    folded = {name.lower() for name in names}
    for name in names:
        parent = name
        while "/" in parent:
            parent = parent.rsplit("/", 1)[0]
            if parent.lower() in folded:
                raise ValueError(f"file/directory prefix collision for {name!r}")


def _write_sha256sums(out_dir: Path, archive_name: str, archive_sha256: str) -> Path:
    sums_path = out_dir / "SHA256SUMS"
    entries: dict[str, str] = {}
    if sums_path.is_file():
        for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) == 2 and len(parts[0]) == 64:
                entries[parts[1].lstrip("*")] = parts[0]
    entries[archive_name] = archive_sha256
    text = "".join(f"{entries[name]}  {name}\n" for name in sorted(entries))
    sums_path.write_bytes(text.encode("utf-8"))
    return sums_path


def _stage_dev_dir(dev_dir: Path, parts: dict[str, bytes]) -> None:
    if dev_dir.is_symlink():
        raise ValueError(f"dev-dir {dev_dir} must not be a symlink")
    if dev_dir.exists():
        shutil.rmtree(dev_dir)
    dev_dir.mkdir(parents=True, exist_ok=True)
    for rel, data in sorted(parts.items()):
        dest = dev_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)


def pack(
    plugin_dir: Path,
    *,
    out_dir: Path | None,
    release: bool,
    no_build: bool,
    dev_dir: Path | None,
    locked: bool = False,
    verify_reproducible: bool = False,
    unversioned_copy: bool = False,
    manifest_only_check: bool = False,
) -> dict:
    if plugin_dir.is_symlink():
        raise ValueError(f"plugin directory {plugin_dir} must not be a symlink")
    if not plugin_dir.is_dir():
        raise FileNotFoundError(f"plugin directory not found: {plugin_dir}")

    manifest_path = plugin_dir / "plugin.json"
    if manifest_path.is_symlink():
        raise ValueError("plugin.json must not be a symlink")
    if not manifest_path.is_file():
        raise FileNotFoundError(f"missing plugin.json in {plugin_dir}")
    raw_manifest = manifest_path.read_bytes()
    if len(raw_manifest) > MESSAGE_LIMIT:
        raise ValueError(f"plugin.json exceeds MESSAGE_LIMIT ({MESSAGE_LIMIT} bytes)")
    manifest = json.loads(raw_manifest.decode("utf-8"))
    validate_manifest(manifest)
    if (plugin_dir / "Cargo.toml").is_file():
        cargo_ver = _cargo_package_version(plugin_dir)
        if manifest["version"] != cargo_ver:
            raise ValueError(
                f"version mismatch: plugin.json has {manifest['version']!r}, Cargo.toml has {cargo_ver!r}"
            )
    if manifest_only_check:
        return {
            "id": manifest["id"],
            "version": manifest["version"],
            "manifest_only_check": True,
        }

    manifest_bytes = canonical_manifest_bytes(manifest)
    parts: dict[str, bytes] = {"plugin.json": manifest_bytes}
    seen_lower = {"plugin.json"}
    total_bytes = len(manifest_bytes)
    entry_count = 1

    if manifest.get("entry") == "plugin.wasm":
        wasm_bytes = _build_or_find_wasm(
            plugin_dir,
            release=release,
            no_build=no_build,
            locked=locked,
            verify_reproducible=verify_reproducible,
        )
        if not wasm_bytes.startswith(WASM_MAGIC):
            raise ValueError("plugin.wasm does not start with valid Wasm v1 magic header")
        if len(wasm_bytes) > WASM_LIMIT:
            raise ValueError(f"plugin.wasm exceeds WASM_LIMIT ({WASM_LIMIT} bytes)")
        total_bytes += len(wasm_bytes)
        if total_bytes > EXPANDED_LIMIT:
            raise ValueError(f"expanded package exceeds EXPANDED_LIMIT ({EXPANDED_LIMIT} bytes)")
        parts["plugin.wasm"] = wasm_bytes
        seen_lower.add("plugin.wasm")
        entry_count += 1
    else:
        stray_wasm = plugin_dir / "plugin.wasm"
        if stray_wasm.exists() or stray_wasm.is_symlink():
            raise ValueError("declarative plugin (entry: null) must not contain plugin.wasm")

    assets, total_bytes, entry_count = _collect_assets(
        plugin_dir, seen_lower, total_bytes, entry_count
    )
    parts.update(assets)
    _check_prefix_collisions(list(parts))

    target_out = out_dir if out_dir is not None else (plugin_dir / "dist")
    target_out.mkdir(parents=True, exist_ok=True)
    archive_name = f"{manifest['id']}-v{manifest['version']}.irisplugin"
    archive_path = target_out / archive_name

    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in sorted(parts.items()):
            info = zipfile.ZipInfo(name, ZIP_EPOCH)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)

    archive_bytes = archive_path.read_bytes()
    if len(archive_bytes) > PACKAGE_LIMIT:
        archive_path.unlink(missing_ok=True)
        raise ValueError(f"archive exceeds PACKAGE_LIMIT ({PACKAGE_LIMIT} bytes)")

    archive_sha256 = hashlib.sha256(archive_bytes).hexdigest()
    emitted = [(archive_name, archive_sha256)]
    if unversioned_copy:
        unversioned_name = f"{manifest['id']}.irisplugin"
        shutil.copyfile(archive_path, target_out / unversioned_name)
        emitted.append((unversioned_name, archive_sha256))
    sums_path = target_out / "SHA256SUMS"
    sums_text = "".join(f"{digest}  {name}\n" for name, digest in sorted(emitted, key=lambda x: x[0]))
    sums_path.write_bytes(sums_text.encode("utf-8"))

    if dev_dir is not None:
        _stage_dev_dir(dev_dir, parts)

    return {
        "id": manifest["id"],
        "version": manifest["version"],
        "archive": str(archive_path),
        "sha256": archive_sha256,
        "sha256sums": str(sums_path),
        "entries": sorted(parts),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "dir",
        nargs="?",
        type=Path,
        default=REPO_ROOT,
        help="Plugin project directory containing plugin.json (default: repo root)",
    )
    parser.add_argument("--out", type=Path, default=None, help="Output directory (default: <dir>/dist)")
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--release", action="store_true", help="Build Wasm in release profile (default)")
    profile.add_argument("--debug", action="store_true", help="Build Wasm in debug profile")
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Skip cargo build and use existing compiled Wasm artifact",
    )
    parser.add_argument(
        "--dev-dir",
        type=Path,
        default=None,
        help="Also stage unpacked files for Iris dev hot-reload",
    )
    parser.add_argument(
        "--locked",
        action="store_true",
        help="Require Cargo.lock to remain unchanged (--locked)",
    )
    parser.add_argument(
        "--verify-reproducible",
        action="store_true",
        help="Compile twice in clean target directories and assert identical Wasm SHA-256",
    )
    parser.add_argument(
        "--unversioned-copy",
        action="store_true",
        help="Also emit <id>.irisplugin alongside <id>-v<version>.irisplugin in SHA256SUMS",
    )
    parser.add_argument(
        "--manifest-only-check",
        action="store_true",
        help="Validate plugin.json and Cargo.toml alignment without compiling Wasm",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = pack(
            args.dir,
            out_dir=args.out,
            release=not args.debug,
            no_build=args.no_build,
            dev_dir=args.dev_dir,
            locked=args.locked,
            verify_reproducible=args.verify_reproducible,
            unversioned_copy=args.unversioned_copy,
            manifest_only_check=args.manifest_only_check,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (ValueError, FileNotFoundError, FileExistsError, RuntimeError, OSError, subprocess.CalledProcessError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
