"""mobsec CLI.

    python -m mobsec app/src/main/AndroidManifest.xml ios/App/Info.plist
    python -m mobsec --format sarif --fail-on high path/to/repo

Directories are walked for AndroidManifest.xml, network security config XML
under res/xml, and Info.plist. Exit code 1 if any finding is at or above
--fail-on.
"""
import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .android import check_manifest, check_network_security_config
from .findings import SEVERITY_ORDER, at_or_above
from .ios import check_info_plist
from .sarif import to_sarif

SKIP_DIRS = {".git", ".mobsec", "build", "node_modules", "Pods", ".gradle", "DerivedData"}


def classify(path: Path):
    name = path.name
    if name == "AndroidManifest.xml":
        return "manifest"
    if name == "Info.plist":
        return "plist"
    if path.suffix == ".xml" and path.parent.name == "xml":
        try:
            head = path.read_bytes()[:4096]
        except OSError:
            return None
        if b"<network-security-config" in head:
            return "nsc"
    return None


def sniff(path: Path):
    """Content based type for files passed explicitly on the command line."""
    if path.suffix == ".plist":
        return "plist"
    head = path.read_bytes()[:4096]
    if b"<network-security-config" in head:
        return "nsc"
    if b"<manifest" in head:
        return "manifest"
    return None


def discover(paths):
    for p in map(Path, paths):
        if p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.is_file() and not (set(f.parts) & SKIP_DIRS) and classify(f):
                    yield f
        elif p.is_file():
            yield p


def run(paths):
    findings, errors = [], []
    for f in discover(paths):
        try:
            kind = classify(f) or sniff(f)
            if kind is None:
                errors.append(f"{f}: not a manifest, network security config or plist")
                continue
            data = f.read_bytes()
            if kind == "manifest":
                findings += check_manifest(data, str(f))
            elif kind == "plist":
                findings += check_info_plist(data, str(f))
            elif kind == "nsc":
                findings += check_network_security_config(data, str(f))
        except Exception as exc:  # report and keep going
            errors.append(f"{f}: {exc}")
    findings.sort(key=lambda x: (-SEVERITY_ORDER[x.severity], x.file, x.rule))
    return findings, errors


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="mobsec", description="Check mobile app security config files.")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    ap.add_argument("--fail-on", choices=tuple(SEVERITY_ORDER), default="high")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)

    findings, errors = run(args.paths)
    if args.format == "json":
        print(json.dumps({"findings": [f.to_dict() for f in findings], "errors": errors}, indent=2))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(findings, __version__), indent=2))
    else:
        for f in findings:
            el = f" [{f.element}]" if f.element else ""
            print(f"{f.severity.upper():8} {f.rule:20} {f.control:8} {f.file}{el}\n         {f.message}")
        for e in errors:
            print(f"ERROR    {e}", file=sys.stderr)
        print(f"\n{len(findings)} finding(s), {len(errors)} error(s)")
    return 1 if at_or_above(findings, args.fail_on) or errors else 0


if __name__ == "__main__":
    sys.exit(main())
