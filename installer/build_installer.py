"""Build the SAnalyzer Windows installer (Inno Setup 6).

Usage (from anywhere):
    py -3 installer\\build_installer.py [--version 1.0.0] [--iscc PATH]

Requires Inno Setup 6 (ISCC.exe). If it is missing:
    winget install JRSoftware.InnoSetup
or download it from https://jrsoftware.org/isdl.php

Output:
    dist\\SAnalyzer-Setup-<version>.exe
"""
import argparse
import os
import shutil
import subprocess
import sys

APP_VERSION = "1.0.0"

ROOT_FILES = ["server.py", "run.bat", "README.md", "LICENSE"]
ROOT_DIRS = [
    "webcontent",
    "harness",
    "mcp",
    "providers",
    "security",
    "export",
    "checklists",
    "tests",
]
IGNORE_NAMES = {"__pycache__", ".venv", "data", "dist", "installer", ".git", ".screenshots"}


def find_iscc(explicit=None):
    candidates = []
    if explicit:
        candidates.append(explicit)
    for env in ("LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env)
        if base:
            candidates.append(os.path.join(base, "Programs", "Inno Setup 6", "ISCC.exe"))
            candidates.append(os.path.join(base, "Inno Setup 6", "ISCC.exe"))
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    which = shutil.which("ISCC.exe") or shutil.which("iscc")
    if which:
        return which
    return None


def ignore_pycache(_dir, names):
    return {n for n in names if n in IGNORE_NAMES or n.endswith((".pyc", ".pyo"))}


def stage_project(root, stage):
    if os.path.isdir(stage):
        shutil.rmtree(stage)
    os.makedirs(stage)
    for name in ROOT_FILES:
        src = os.path.join(root, name)
        if not os.path.isfile(src):
            raise SystemExit("missing required project file: %s" % src)
        shutil.copy2(src, os.path.join(stage, name))
    for name in ROOT_DIRS:
        src = os.path.join(root, name)
        if not os.path.isdir(src):
            raise SystemExit("missing required project directory: %s" % src)
        shutil.copytree(src, os.path.join(stage, name), ignore=ignore_pycache)
    # sanity: no runtime state or virtualenvs inside the payload
    for base, dirs, files in os.walk(stage):
        for d in dirs:
            if d in IGNORE_NAMES:
                raise SystemExit("unexpected directory in payload: %s" % os.path.join(base, d))
    count = sum(len(f) for _, _, f in os.walk(stage))
    print("staged %d files -> %s" % (count, stage))


def main():
    ap = argparse.ArgumentParser(description="Build the SAnalyzer Windows installer")
    ap.add_argument("--version", default=APP_VERSION, help="installer/app version (default %s)" % APP_VERSION)
    ap.add_argument("--iscc", default=None, help="path to ISCC.exe (Inno Setup 6)")
    ap.add_argument("--keep-stage", action="store_true", help="keep dist\\stage after building")
    args = ap.parse_args()

    installer_dir = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(installer_dir)
    dist = os.path.join(root, "dist")
    stage = os.path.join(dist, "stage")
    os.makedirs(dist, exist_ok=True)

    iscc = find_iscc(args.iscc)
    if not iscc:
        raise SystemExit(
            "Inno Setup 6 compiler (ISCC.exe) was not found.\n"
            "Install it with:  winget install JRSoftware.InnoSetup\n"
            "or download from: https://jrsoftware.org/isdl.php"
        )

    icon = os.path.join(installer_dir, "sanalyzer.ico")
    if not os.path.isfile(icon):
        print("icon missing — generating installer\\sanalyzer.ico ...")
        subprocess.check_call([sys.executable, os.path.join(installer_dir, "make_icon.py")])

    stage_project(root, stage)

    iss = os.path.join(installer_dir, "SAnalyzer.iss")
    cmd = [iscc, "/DMyAppVersion=%s" % args.version, iss]
    print("running:", " ".join('"%s"' % c if " " in c else c for c in cmd))
    rc = subprocess.call(cmd, cwd=installer_dir)
    if rc != 0:
        raise SystemExit("ISCC failed with exit code %d" % rc)

    if not args.keep_stage:
        shutil.rmtree(stage, ignore_errors=True)

    setup = os.path.join(dist, "SAnalyzer-Setup-%s.exe" % args.version)
    if not os.path.isfile(setup):
        raise SystemExit("build finished but %s was not produced" % setup)
    size_mb = os.path.getsize(setup) / (1024.0 * 1024.0)
    print("built %s (%.2f MB)" % (setup, size_mb))


if __name__ == "__main__":
    main()
