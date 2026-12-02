#!/usr/bin/env python3
"""
binwalk-wsl — Windows wrapper for binwalk running inside WSL Ubuntu.

binwalk v2 is POSIX-only (imports `pwd`, uses fork) and binwalk v3 needs a Rust
toolchain, so on this host binwalk lives in WSL (Ubuntu) and this wrapper bridges
Windows paths, argument quoting and exit codes.

Usage:
    python binwalk_win.py <binwalk args...>

    python binwalk_win.py "D:\\samples\\firmware.bin"
    python binwalk_win.py -e --run-as=root "D:\\samples\\fw.bin"
    python binwalk_win.py --entropy "D:\\samples\\fw.bin"
    python binwalk_win.py --selftest
"""

import os
import re
import subprocess
import sys
import tempfile

DISTRO = os.environ.get("BINWALK_WSL_DISTRO", "Ubuntu")


def to_wsl_path(path: str) -> str:
    """Convert a Windows path (D:\\a\\b or D:/a/b) into a WSL /mnt/<drive>/a/b path."""
    if path.startswith("/"):
        return path
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", path)
    if not m:
        return path
    drive, rest = m.group(1).lower(), m.group(2).replace("\\", "/")
    return f"/mnt/{drive}/{rest}"


def is_extract_flag(arg: str) -> bool:
    """True only for -e, --extract, --extract=..., or known binwalk short clusters like -Me."""
    if arg in ("-e", "--extract") or arg.startswith("--extract="):
        return True
    if re.fullmatch(r"-[BMqvrtz]*e[BMqvrtz]*", arg):
        return True
    return False


def wsl_available() -> bool:
    try:
        r = subprocess.run(["wsl", "-d", DISTRO, "-e", "true"],
                           capture_output=True, timeout=90)
        return r.returncode == 0
    except Exception:
        return False


def run(args: list, as_root: bool = False) -> int:
    cmd = ["wsl", "-d", DISTRO]
    if as_root:
        cmd += ["-u", "root"]
    cmd += ["-e", "binwalk"] + args
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    for raw in iter(proc.stdout.readline, b""):
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
    proc.wait()
    return proc.returncode


def selftest() -> bool:
    # path translation
    assert to_wsl_path(r"D:\reverse-tools\my tools\x.bin") == "/mnt/d/reverse-tools/my tools/x.bin"
    assert to_wsl_path("D:/x/y.bin") == "/mnt/d/x/y.bin"
    assert to_wsl_path("/mnt/d/x/y.bin") == "/mnt/d/x/y.bin"

    if not wsl_available():
        print("SELFTEST: path conversion PASS, WSL distro unavailable (SKIP binwalk call)")
        return True

    # build a file with an embedded gzip stream and make sure binwalk finds it
    payload = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + b"\x00" * 8
    fd, tmp = tempfile.mkstemp(suffix=".bin")
    with os.fdopen(fd, "wb") as f:
        f.write(b"\x00" * 64 + payload + b"\x00" * 64)

    try:
        out = subprocess.run(
            ["wsl", "-d", DISTRO, "-e", "binwalk", to_wsl_path(tmp)],
            capture_output=True, text=True, timeout=180,
        )
        blob = (out.stdout or "") + (out.stderr or "")
        assert "gzip" in blob.lower(), f"gzip signature not detected:\n{blob[:500]}"
        print("SELFTEST: PASS (WSL bridge + gzip signature detected)")
        return True
    finally:
        os.unlink(tmp)


def main() -> int:
    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        print("Wrapper flags: --selftest, --as-root, --no-root, --binwalk-help")
        return 0 if argv else 1
    if argv[0] == "--selftest":
        return 0 if selftest() else 1

    if not wsl_available():
        print(f"ERROR: WSL distro '{DISTRO}' not reachable. Run: wsl -d {DISTRO} -e binwalk --help",
              file=sys.stderr)
        return 2

    if argv[0] == "--binwalk-help":
        argv = ["--help"] + argv[1:]

    as_root = "--as-root" in argv
    no_root = "--no-root" in argv
    extract = any(is_extract_flag(a) for a in argv)
    argv = [a for a in argv if a not in ("--as-root", "--no-root")]
    if extract:
        if not no_root:
            as_root = True
            # binwalk insists on an explicit --run-as when itself running as root,
            # otherwise the extractor module refuses to load.
            if not any(a.startswith("--run-as") for a in argv):
                argv.append("--run-as=root")
        # binwalk defaults -C to the *current* directory, which scatters output into
        # whatever cwd the agent happened to use. Default it to the target's folder.
        if not any(a in ("-C", "--directory") or a.startswith(("-C", "--directory")) for a in argv):
            targets = [a for a in argv
                       if not a.startswith("-") and os.path.exists(a)]
            if targets:
                outdir = os.path.dirname(os.path.abspath(targets[0])) or "."
                argv += ["-C", to_wsl_path(outdir)]

    return run([to_wsl_path(a) for a in argv], as_root=as_root)


if __name__ == "__main__":
    sys.exit(main())
