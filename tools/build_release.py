"""
Defender-safe hardened release builder for AgyLauncher (Windows amd64 & Linux amd64/arm64):
  1. Regenerates embedded Win32 icon/manifest COFF (.syso) and fresh split-key SHA-256 CTR string vault.
  2. Stages a temporary Go build tree with opaque module name, package paths, and internal symbol names
     so .gopclntab / reflection tables expose no revealing business package/function/struct names,
     while keeping Go stdlib untouched so Windows Defender does not trigger garble false positives.
  3. Builds with official `go build -trimpath` for requested target(s):
       --target windows-amd64  (default; also supports legacy positional [output_exe])
       --target linux-amd64
       --target linux-arm64
       --target all
  4. Executes binary `--self-test` on matching host OS and scans output bytes for zero plaintext leaks.
"""
import argparse
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

PKG_MAP = {
    "internal/cert": "internal/k1",
    "internal/config": "internal/k2",
    "internal/launcher": "internal/k3",
    "internal/proxy": "internal/k4",
    "internal/rewrite": "internal/k5",
    "internal/ui": "internal/k6",
    "internal/upstream": "internal/k7",
    "internal/vault": "internal/k8",
}

SYMBOL_MAP = {
    "ProcessPayload": "P01",
    "IsInitPath": "P02",
    "IsStreamPath": "P03",
    "ClassifyRoute": "P04",
    "Decompress": "P05",
    "handleInnerHTTP": "h01",
    "handleEntryHTTP": "h02",
    "handleConnect": "h03",
    "shouldHandleHost": "h04",
    "recordInitStatus": "h05",
    "recordSimpleEvent": "h06",
    "recordChatStatus": "h07",
    "noticeMainConnected": "h08",
    "noticeAuthTunnel": "h09",
    "SyncWSLListeners": "H10",
    "EffectiveProxyURL": "H11",
    "DetectClientExe": "L01",
    "IsClientRunning": "L02",
    "BuildShellExports": "L03",
    "buildChildEnv": "l03",
    "mergeWSLEnv": "l04",
    "wslVarBase": "l05",
    "parseSingletonLockPID": "l06",
    "ProbeRemoteTLS": "U01",
    "ReadSystemProxy": "U02",
    "DialTunnel": "U03",
    "DetectWSLHostIPs": "U06",
    "IsWSLMirroredMode": "U07",
    "ParseWSLMirroredConfig": "U08",
    "CanDialTCP": "U09",
    "DecodeConfigText": "U10",
    "DetectConfiguredWSLDistro": "U11",
    "ProbeWSLGatewayIP": "U12",
    "ParseProcNetRouteGateway": "U13",
    "IsLocalInterfaceIP": "U14",
    "dialHTTPConnect": "u04",
    "dialSOCKS5": "u05",
    "readGnomeSystemProxy": "u06",
    "readKDESystemProxy": "u07",
    "parseKDEKioslaverc": "u08",
    "GetCertificateForHost": "C01",
    "EnsureCA": "C02",
    "StatusSnapshot": "S01",
    "DiagLevel": "D01",
    "DiagWaiting": "D02",
    "DiagSuccess": "D03",
    "DiagPending": "D04",
    "DiagRejected": "D05",
}

TARGETS = {
    "windows-amd64": ("windows", "amd64", "AgyLauncher.exe"),
    "linux-amd64": ("linux", "amd64", "agy-launcher-linux-amd64"),
    "linux-arm64": ("linux", "arm64", "agy-launcher-linux-arm64"),
}


def _apply_code_transforms(code: str) -> str:
    pkg_short = {
        "cert": "k1",
        "config": "k2",
        "launcher": "k3",
        "proxy": "k4",
        "rewrite": "k5",
        "ui": "k6",
        "upstream": "k7",
        "vault": "k8",
    }
    for old_p, new_p in pkg_short.items():
        code = re.sub(rf"^package {old_p}\b", f"package {new_p}", code, flags=re.MULTILINE)
        code = re.sub(rf"\b{old_p}\.", f"{new_p}.", code)
    for old_sym, new_sym in SYMBOL_MAP.items():
        code = re.sub(rf"\b{old_sym}\b", new_sym, code)
    return code


def _rewrite_code_only(text: str) -> str:
    """Apply identifier rewrites to Go code, leaving literals and comments intact.

    The previous implementation ran the package-qualifier regex over the whole
    file.  That also rewrote string literals such as
    "org.gnome.system.proxy.https" into "org.gnome.system.k4.https", so the
    released Linux binaries asked gsettings for a nonexistent schema and
    silently fell back to a direct connection.
    """
    out = []
    code_start = 0
    i, n = 0, len(text)

    def flush_code(end: int) -> None:
        out.append(_apply_code_transforms(text[code_start:end]))

    while i < n:
        ch = text[i]
        rest = text[i:i + 2]
        if rest == "//":
            flush_code(i)
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(text[i:j])
            i = code_start = j
            continue
        if rest == "/*":
            flush_code(i)
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(text[i:j])
            i = code_start = j
            continue
        if ch == "`":
            flush_code(i)
            j = text.find("`", i + 1)
            j = n if j < 0 else j + 1
            out.append(text[i:j])
            i = code_start = j
            continue
        if ch in ('"', "'"):
            flush_code(i)
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == ch:
                    j += 1
                    break
                j += 1
            out.append(text[i:j])
            i = code_start = j
            continue
        i += 1
    flush_code(n)
    return "".join(out)


def transform_go_source(text: str) -> str:
    # Import paths live inside string literals, so rewrite those explicitly
    # before the code-only pass; all other literal content stays untouched.
    for old_pkg, new_pkg in PKG_MAP.items():
        text = text.replace(f'"agy-unlocker/{old_pkg}"', f'"app/{new_pkg}"')
    return _rewrite_code_only(text)


def run_step(cmd, cwd, env=None):
    print(">>", " ".join(str(c) for c in cmd))
    res = subprocess.run(cmd, cwd=cwd, env=env, text=True)
    if res.returncode != 0:
        sys.exit(res.returncode)


def stage_source(tmp: pathlib.Path, include_syso: bool) -> None:
    (tmp / "go.mod").write_text("module app\n\ngo 1.23\n", encoding="utf-8")

    cmd_dst = tmp / "cmd" / "main"
    cmd_dst.mkdir(parents=True, exist_ok=True)
    for p in sorted((ROOT / "cmd" / "agy-unlocker").iterdir()):
        if p.suffix == ".go" and not p.name.endswith("_test.go"):
            (cmd_dst / p.name).write_text(transform_go_source(p.read_text(encoding="utf-8")), encoding="utf-8")
        elif include_syso and p.suffix == ".syso":
            shutil.copy2(p, cmd_dst / p.name)

    for old_rel, new_rel in PKG_MAP.items():
        src_dir = ROOT / old_rel
        dst_dir = tmp / new_rel
        dst_dir.mkdir(parents=True, exist_ok=True)
        for idx, p in enumerate(sorted(src_dir.glob("*.go"))):
            if p.name.endswith("_test.go"):
                continue
            obf_name = f"f_{idx:02d}_{abs(hash(p.name)) % 9000 + 1000}.go"
            (dst_dir / obf_name).write_text(transform_go_source(p.read_text(encoding="utf-8")), encoding="utf-8")


def can_run_native(goos: str, goarch: str) -> bool:
    host_os = platform.system().lower()
    machine = platform.machine().lower()
    host_arch = "amd64" if machine in ("amd64", "x86_64") else ("arm64" if machine in ("arm64", "aarch64") else machine)
    return host_os == goos and host_arch == goarch


def build_target(target_name: str, out_override: str = "") -> pathlib.Path:
    goos, goarch, default_name = TARGETS[target_name]
    if out_override:
        out_path = pathlib.Path(os.path.abspath(out_override))
    else:
        out_path = ROOT / "dist" / default_name
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path = out_path.resolve()

    tmp = pathlib.Path(tempfile.mkdtemp(prefix=f"agy-{target_name}-"))
    try:
        stage_source(tmp, include_syso=(goos == "windows"))
        env = os.environ.copy()
        env["CGO_ENABLED"] = "0"
        env["GOOS"] = goos
        env["GOARCH"] = goarch
        ldflags = "-H=windowsgui -s -w -buildid=" if goos == "windows" else "-s -w -buildid="
        run_step(
            ["go", "build", "-trimpath", "-ldflags", ldflags, "-o", str(out_path), "./cmd/main"],
            cwd=tmp,
            env=env,
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    if can_run_native(goos, goarch):
        td = pathlib.Path(tempfile.mkdtemp(prefix="agy-st-"))
        try:
            run_step([str(out_path), "--self-test", "--data-dir", str(td)], cwd=ROOT)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    run_step([sys.executable, str(ROOT / "tools" / "audit_binary.py"), str(out_path)], cwd=ROOT)
    return out_path


def main():
    parser = argparse.ArgumentParser(description="Build hardened AgyLauncher release binaries.")
    parser.add_argument("output", nargs="?", default="", help="Optional output path (single-target mode)")
    parser.add_argument(
        "--target",
        default="windows-amd64",
        choices=["windows-amd64", "linux-amd64", "linux-arm64", "all"],
        help="Build target platform (default: windows-amd64)",
    )
    args = parser.parse_args()

    selected = list(TARGETS.keys()) if args.target == "all" else [args.target]
    if "windows-amd64" in selected:
        run_step([sys.executable, str(ROOT / "tools" / "gen_rsrc.py")], cwd=ROOT)
    run_step([sys.executable, str(ROOT / "tools" / "gen_vault.py")], cwd=ROOT)

    for target_name in selected:
        override = args.output if len(selected) == 1 else ""
        build_target(target_name, override)


if __name__ == "__main__":
    main()
