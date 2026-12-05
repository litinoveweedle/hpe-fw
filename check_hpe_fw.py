#!/usr/bin/env python3
"""Nagios/Icinga firmware monitoring from the files written by hpe_fw_manage.py."""

import argparse
import re
import sys
import time

import hpe_fw as fw

# Nagios Exit Codes
STATE_OK = 0
STATE_WARNING = 1
STATE_CRITICAL = 2
STATE_UNKNOWN = 3


class NagiosArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        print(f"UNKNOWN: {message}")
        self.exit(STATE_UNKNOWN)


def main():
    parser = NagiosArgumentParser(description="Nagios plugin for HPE ProLiant firmware (reads the hpe_fw_manage.py --check manifest)")
    parser.add_argument("--store-dir", default="/var/lib/hpe_fw", help="Directory written by hpe_fw_manage.py --check")
    parser.add_argument("--max-age", type=int, default=172800,
                        help="Seconds after which local.json or remote.json is considered stale (WARNING)")
    parser.add_argument("--warn-on-optional", action="store_true", help="Treat Optional updates as WARNING")
    parser.add_argument("--ignore", action="append", default=[], help="Regex of component names to ignore")
    args = parser.parse_args()

    if args.max_age <= 0:
        parser.error("--max-age must be positive")
    try:
        ignore_patterns = fw.compile_ignore_patterns(args.ignore)
    except re.error as exc:
        parser.error(f"invalid --ignore regex: {exc}")

    try:
        manifest = fw.read_remote_manifest(args.store_dir)
        local = fw.read_local_manifest(args.store_dir)
    except RuntimeError as exc:
        print(f"UNKNOWN: {exc}")
        sys.exit(STATE_UNKNOWN)
    installed_items = fw.filter_ignored(local["installed_items"], ignore_patterns)
    if not installed_items:
        print("UNKNOWN: No non-ignored firmware items with target IDs and versions in the local inventory.")
        sys.exit(STATE_UNKNOWN)

    notes = []
    model_label, slug = manifest.get("model", "unknown"), manifest.get("slug", "unknown")
    now = time.time()
    age = max(0, int(now - manifest["refreshed_at"]))
    local_age = max(0, int(now - local["refreshed_at"]))
    stale = age > args.max_age or local_age > args.max_age
    for label, value in (("remote.json", age), ("local.json", local_age)):
        if value > args.max_age:
            notes.append(f"STALE: {label} refreshed {value // 3600}h ago (limit {args.max_age // 3600}h); is hpe_fw_manage.py --check running?")

    result = fw.analyze(
        installed_items, manifest["repo_packages"],
        lambda pkg: (fw.manifest_severity(manifest, pkg), ""),
    )
    unresolved, matched_components = result["unresolved"], result["matched"]
    updates = {"critical": [], "recommended": [], "optional": [], "unknown": []}
    for update in result["updates"]:
        severity, inst, pkg = update["severity"], update["component"], update["package"]
        label = "NO SEVERITY" if severity == "unknown" else severity.upper()
        finding = (
            f"[{label}] {inst['name']}: {inst['version']} -> {pkg['version']}{fw.bridge_note(update)} "
            f"(Reboot: {pkg['reboot']}, File: {pkg['filename']})"
        )
        if severity == "unknown":
            finding += " - severity not available"
        updates[severity].append(finding)

    if updates["critical"]:
        state, prefix = STATE_CRITICAL, "CRITICAL"
    elif updates["recommended"] or updates["unknown"] or (args.warn_on_optional and updates["optional"]):
        state, prefix = STATE_WARNING, "WARNING"
    elif unresolved or not matched_components:
        state, prefix = STATE_UNKNOWN, "UNKNOWN"
    elif stale:
        state, prefix = STATE_WARNING, "WARNING"
    else:
        state, prefix = STATE_OK, "OK"

    summary = (
        f"{prefix} ({model_label} / {slug}): {len(updates['critical'])} Critical, "
        f"{len(updates['recommended'])} Recommended, {len(updates['optional'])} Optional, "
        f"{len(updates['unknown'])} unknown-severity updates; "
        f"{len(unresolved)} unresolved ({matched_components}/{len(installed_items)} components matched)"
    )
    perfdata = (
        f"critical={len(updates['critical'])} recommended={len(updates['recommended'])} "
        f"optional={len(updates['optional'])} unknown_severity={len(updates['unknown'])} "
        f"unresolved={len(unresolved)} matched={matched_components} total={len(installed_items)} "
        f"remote_age={age}s local_age={local_age}s"
    )

    print(f"{summary} | {perfdata}")
    for severity in ("critical", "recommended", "optional", "unknown"):
        for line in updates[severity]:
            print(line)
    for line in unresolved:
        print(f"UNRESOLVED: {line} (exclude with --ignore if appropriate)")
    for note in notes:
        print(f"NOTE: {note}")
    sys.exit(state)


if __name__ == "__main__":
    main()
