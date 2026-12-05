#!/usr/bin/env python3
"""Check, download and flash HPE firmware (run --check from cron).

--check        write <store>/local.json (installed inventory) and <store>/remote.json
               (HPE catalog candidates and severities)
--check-local  write only local.json from the iLO inventory (no network)
--download     download the packages of pending updates to <store>/packages
--flash        list eligible packages; add --firmware FILE to flash one downloaded package

Actions can be combined and always run in that order. Every run reads the live inventory
first and updates local.json, so --download and --flash always see the current state; they
need remote.json from an earlier --check unless --check is included in the same invocation.
The Nagios plugin check_hpe_fw.py only reads local.json and remote.json.
"""

import argparse
import fcntl
import os
import re
import subprocess
import sys
import time

import hpe_fw as fw

DEFAULT_STORE_DIR = "/var/lib/hpe_fw"
FLASHABLE_SUFFIX = ".fwpkg"


def write_local(args, installed, notes):
    manifest = {
        "schema": fw.LOCAL_SCHEMA,
        "refreshed_at": time.time(),
        "installed": [fw.installed_to_record(item) for item in installed],
    }
    return fw.atomic_write_json(os.path.join(args.store_dir, fw.LOCAL_NAME), manifest, notes)


def check_remote(args, installed, notes):
    """Fetch the catalog and write remote.json; returns an exit code."""
    try:
        model_label, slug, repo_url = fw.resolve_repo(args.ilorest_path, args.gen_slug, args.repo_url, args.timeout, notes)
        catalog = fw.extract_repo_packages(fw.fetch_json(repo_url, args.cache_dir, args.cache_ttl, args.timeout, notes))
        if not catalog:
            raise RuntimeError("No usable firmware packages in the catalog.")
    except RuntimeError as exc:
        print(f"ERROR: {exc}")
        return 1

    installed_targets = set().union(*(item["targets"] for item in installed))
    candidates = [pkg for pkg in catalog if pkg["targets"] & installed_targets]
    result = fw.analyze(
        installed, candidates,
        lambda pkg: fw.resolve_severity(pkg, repo_url, args.store_dir, args.cache_ttl, args.timeout, notes),
    )
    manifest = {
        "schema": fw.REMOTE_SCHEMA,
        "refreshed_at": time.time(),
        "model": model_label,
        "slug": slug,
        "repo_url": repo_url,
        "packages": [fw.package_to_record(pkg) for pkg in candidates],
        "severities": {u["package"]["filename"]: u["severity"] for u in result["updates"]},
    }
    if not fw.atomic_write_json(os.path.join(args.store_dir, fw.REMOTE_NAME), manifest, notes):
        return 1

    print(f"{model_label} / {slug}: {len(candidates)} candidate package(s), "
          f"{len(result['updates'])} pending update(s), {len(result['unresolved'])} unresolved")
    for update in result["updates"]:
        print(f"CHECKED {update['component']['name']}: {update['component']['version']} -> "
              f"{update['package']['version']}{fw.bridge_note(update)} "
              f"({update['package']['filename']}) [{update['severity']}]")
    for item in result["current"]:
        print(f"CHECKED {item['name']}: {item['version']} [up to date]")
    for line in result["unresolved"]:
        print(f"CHECKED {line} [unresolved]")
    return 0


def skip_reason(update, args):
    """Why an update must not be downloaded or flashed, or None."""
    inst, pkg = update["component"], update["package"]
    if not pkg["filename"].endswith(FLASHABLE_SUFFIX):
        return f"{pkg['filename']} is not an ilorest-flashable {FLASHABLE_SUFFIX} package"
    if args.min_severity and update["severity"] not in args.min_severity:
        return f"severity '{update['severity']}' not in --min-severity"
    minimum = pkg["minimum_active_version"]
    if minimum:
        parsed_min = fw.parse_version(minimum)
        if parsed_min is None or inst["parsed_version"] is None or inst["parsed_version"] < parsed_min:
            return f"installed version {inst['version']} is below the required minimum {minimum}"
    return None


def flash(ilorest_path, package_path, timeout):
    """Flash a package with ilorest and return its (exit code, output)."""
    try:
        proc = subprocess.run(
            [ilorest_path, "flashfwpkg", package_path],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return 1, f"timed out after {timeout}s"
    except OSError as exc:
        return 1, str(exc)
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def describe(update):
    inst, pkg = update["component"], update["package"]
    return (f"{inst['name']}: {inst['version']} -> {pkg['version']}{fw.bridge_note(update)} "
            f"[{update['severity']}] ({pkg['filename']})")


def download(args, updates, repo_url, notes):
    failures = 0
    for update in updates:
        pkg, title = update["package"], describe(update)
        dest = os.path.join(args.download_dir, os.path.basename(pkg["filename"]))
        sha256 = None
        if args.verify_checksum:
            sha256 = fw.sha256_for_package(pkg, repo_url, args.cache_dir, args.cache_ttl, args.timeout, notes)
            if not sha256:
                print(f"SKIPPED {title}: no published SHA-256 to verify the download (--verify-checksum given)")
                continue
        try:
            downloaded = fw.download_package(fw.repo_file_url(repo_url, pkg["filename"]), dest, sha256, args.timeout)
        except RuntimeError as exc:
            print(f"FAILED {update['component']['name']}: {exc}")
            failures += 1
            continue
        print(f"{'DOWNLOADED' if downloaded else 'REUSED'} {title}")
    return failures


def flash_selected(args, updates, ilorest_path):
    failures = 0
    for update in updates:
        pkg, title = update["package"], describe(update)
        path = os.path.join(args.download_dir, os.path.basename(pkg["filename"]))
        if not os.path.isfile(path):
            print(f"SKIPPED {title}: package not downloaded (run --download)")
            failures += 1
            continue
        print(f"FLASHING {title} (reboot: {pkg['reboot']})")
        code, output = flash(ilorest_path, path, args.flash_timeout)
        if code:
            print(f"FAILED {update['component']['name']}: ilorest exit {code}: {output}")
            failures += 1
        else:
            print(f"FLASHED {title}: update staged; check the iLO update task and reboot if required")
    return failures


def run(args):
    notes = []
    checking = args.check or args.check_local
    try:
        args.ilorest_path = fw.find_ilorest()
        installed = fw.extract_installed_items(fw.get_local_inventory(args.ilorest_path, timeout=args.timeout))
        if not installed:
            raise RuntimeError("No firmware items with target IDs and versions in ilorest output.")
    except RuntimeError as exc:
        print(f"ERROR: {exc}")
        return 1 if checking else 2

    # The local manifest is always brought up to date first, so every action sees the current inventory.
    local_written = write_local(args, installed, notes)
    if local_written and checking:
        print(f"CHECKED inventory: {len(installed)} component(s) written to {fw.LOCAL_NAME}")
    code = 0
    if not local_written and checking:
        code = 1
    if code == 0 and args.check:
        code = check_remote(args, installed, notes)
    if code == 0 and (args.download or args.flash):
        code = act(args, installed, notes)
    for note in notes:
        print(f"NOTE: {note}")
    return code


def act(args, installed, notes):
    try:
        remote = fw.read_remote_manifest(args.store_dir)
    except RuntimeError as exc:
        print(f"ERROR: {exc}")
        return 2
    result = fw.analyze(
        fw.filter_ignored(installed, args.ignore), remote["repo_packages"],
        lambda pkg: (fw.manifest_severity(remote, pkg), ""),
    )
    print(f"{remote.get('model', 'unknown')} / {remote.get('slug', 'unknown')}: "
          f"{len(result['updates'])} update(s) pending, {len(result['unresolved'])} unresolved")
    for line in result["unresolved"]:
        print(f"SKIPPED {line} [unresolved]")

    selected = []
    for update in result["updates"]:
        reason = skip_reason(update, args)
        if reason:
            print(f"SKIPPED {describe(update)}: {reason}")
        else:
            selected.append(update)

    if args.firmware is not None:
        matches = [update for update in selected if update["package"]["filename"] == args.firmware]
        if not matches:
            print(f"ERROR: {args.firmware} is not an eligible pending firmware package; "
                  "use the filename printed by --check")
            return 2
        selected = matches[:1]

    if args.flash and args.firmware is None:
        for update in selected:
            pkg = update["package"]
            path = os.path.join(args.download_dir, os.path.basename(pkg["filename"]))
            package_state = "downloaded" if os.path.isfile(path) else "not downloaded"
            print(f"FLASH CANDIDATE {describe(update)} (reboot: {pkg['reboot']}; {package_state})")
        print("WARNING: Preview only; nothing was flashed. Use --flash --firmware FILE to flash one package.")
        return 0

    if args.download:
        failures = download(args, selected, remote["repo_url"], notes)
        if failures:
            return 1
    if args.flash:
        return 1 if flash_selected(args, selected, args.ilorest_path) else 0
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="Write local.json (installed inventory) and remote.json (HPE catalog and severities)")
    parser.add_argument("--check-local", action="store_true",
                        help="Write only local.json from the iLO inventory (no network)")
    parser.add_argument("--download", action="store_true",
                        help="Download all pending packages, or select one with --firmware")
    parser.add_argument("--flash", action="store_true",
                        help="List eligible packages; use --firmware FILE to flash exactly one downloaded package")
    parser.add_argument("--firmware", default=None,
                        help="Exact package filename from --check (selects one package for --download/--flash)")
    parser.add_argument("--store-dir", default=DEFAULT_STORE_DIR, help="Directory for local.json, remote.json, caches and packages")
    parser.add_argument("--download-dir", default=None, help="Package directory (default: <store-dir>/packages)")
    parser.add_argument("--gen-slug", default=None, help="Override SDR slug (e.g. fwpp-gen10)")
    parser.add_argument("--repo-url", default=None, help="Override full URL to fwrepo.json")
    parser.add_argument("--cache-ttl", type=int, default=3600, help="Catalog/sidecar cache TTL in seconds")
    parser.add_argument("--ignore", action="append", default=[], help="Regex of component names to ignore")
    parser.add_argument("--min-severity", action="append", choices=["critical", "recommended", "optional", "unknown"],
                        help="Handle only these severities (repeatable)")
    parser.add_argument("--verify-checksum", action="store_true",
                        help="With --download: verify against the SHA-256 in the package's JSON sidecar "
                             "and skip packages that have none")
    parser.add_argument("--timeout", type=int, default=60, help="Command and HTTP timeout in seconds")
    parser.add_argument("--flash-timeout", type=int, default=1800, help="Timeout for each ilorest flash in seconds")
    args = parser.parse_args()
    if args.firmware is not None and not (args.download or args.flash):
        parser.error("--firmware requires --download or --flash")
    if not (args.check or args.check_local or args.download or args.flash):
        parser.error("choose at least one of --check, --check-local, --download, --flash")
    if args.download and args.flash and args.firmware is None:
        parser.error("--download --flash requires --firmware to select exactly one package")
    if args.timeout <= 0 or args.flash_timeout <= 0 or args.cache_ttl < 0:
        parser.error("timeouts must be positive and --cache-ttl non-negative")
    try:
        args.ignore = fw.compile_ignore_patterns(args.ignore)
    except re.error as exc:
        parser.error(f"invalid regex: {exc}")

    args.cache_dir = os.path.join(args.store_dir, "cache")
    args.download_dir = args.download_dir or os.path.join(args.store_dir, "packages")
    os.makedirs(args.store_dir, mode=0o755, exist_ok=True)
    with open(os.path.join(args.store_dir, ".lock"), "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            print("ERROR: another hpe_fw_manage.py is already running")
            return 1
        return run(args)


if __name__ == "__main__":
    sys.exit(main())
