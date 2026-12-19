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
import json
import os
import re
import subprocess
import sys
import time

import hpe_fw as fw

DEFAULT_ILOREST_PATH = "/usr/local/bin/ilorest"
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


def run_ilorest(ilorest_path, command, timeout):
    """Run an ilorest command and return its exit code and combined output."""
    try:
        proc = subprocess.run(
            [ilorest_path, *command],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return 1, f"timed out after {timeout}s"
    except OSError as exc:
        return 1, str(exc)
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def flash(ilorest_path, package_path, timeout, tpmover=False):
    """Flash a package with ilorest and return its (exit code, output)."""
    command = ["flashfwpkg", package_path]
    if tpmover:
        command.append("--tpmover")
    return run_ilorest(ilorest_path, command, timeout)


def parse_ilorest_json(output, command):
    """Parse JSON from an iLOrest command that may print a preamble."""
    start = output.find("{")
    if start == -1:
        raise RuntimeError(f"{command} did not return a JSON object")
    try:
        data = json.loads(output[start:])
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{command} returned invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"{command} returned JSON with an unexpected structure")
    return data


def parse_taskqueue(output):
    """Extract task filenames and states from taskqueue --json output."""
    data = parse_ilorest_json(output, "taskqueue --json")
    tasks = []
    for task in data.values():
        if not isinstance(task, dict):
            continue
        filename = task.get("Filename")
        state = task.get("State")
        if isinstance(filename, str) and filename.strip() and isinstance(state, str):
            tasks.append({
                "filename": os.path.basename(filename.strip()),
                "state": state.strip(),
            })
    return tasks


def parse_repository_components(output):
    """Extract firmware identity and repository filenames from listcomp --json."""
    data = parse_ilorest_json(output, "listcomp --json")
    components = []
    for component in data.values():
        if not isinstance(component, dict):
            continue
        filename = component.get("Filepath") or component.get("Filename")
        if not isinstance(filename, str) or not filename.strip():
            continue
        components.append({
            "filename": os.path.basename(filename.strip()),
            "version": str(component.get("Version") or "").strip(),
            "deviceclass": fw.normalize_class(component.get("DeviceClass")),
            "targets": fw.normalize_targets(component.get("Targets")),
        })
    return components


def find_repository_component(update, components):
    """Match a catalog package to its repository entry, including renamed files."""
    package = update["package"]
    filename = os.path.basename(package["filename"])
    version = str(package.get("version") or "").strip()
    deviceclass = fw.normalize_class(package.get("deviceclass"))
    targets = fw.normalize_targets(package.get("targets"))
    matches = [
        component for component in components
        if version
        and deviceclass
        and targets
        and component["version"] == version
        and component["deviceclass"] == deviceclass
        and targets.issubset(component["targets"])
    ]
    exact = [component for component in matches if component["filename"] == filename]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        raise RuntimeError(f"Multiple iLO repository entries match {filename}")
    if len(matches) == 1:
        return matches[0]

    source_stem = os.path.splitext(filename)[0].casefold()
    stem_matches = [
        component for component in matches
        if os.path.splitext(component["filename"])[0].casefold() == source_stem
    ]
    if len(stem_matches) == 1:
        return stem_matches[0]
    if len(matches) > 1:
        raise RuntimeError(
            f"Multiple iLO repository entries match {filename} by version, device class, and targets"
        )
    return None


def reboot_requirement(update):
    value = str(update["package"]["reboot"]).strip().lower()
    if value in {"yes", "true", "required"}:
        return "yes"
    if value in {"no", "false", "not required"}:
        return "no"
    return "unknown"


def print_reboot_notice(updates, queued=False):
    reboot_updates = [update for update in updates if reboot_requirement(update) == "yes"]
    unknown_updates = [update for update in updates if reboot_requirement(update) == "unknown"]
    if reboot_updates:
        names = ", ".join(update["component"]["name"] for update in reboot_updates)
        action = "queued firmware updates" if queued else "staged firmware update"
        print(f"REBOOT REQUIRED: reboot the server to apply the {action} for: {names}.")
    elif not unknown_updates:
        print("No server reboot is required according to package metadata.")
    if unknown_updates:
        names = ", ".join(update["component"]["name"] for update in unknown_updates)
        print(f"Reboot requirement is unknown for: {names}; check package information before rebooting.")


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
        code, output = flash(ilorest_path, path, args.flash_timeout, args.tpmover)
        if code:
            print(f"FAILED {update['component']['name']}: ilorest exit {code}: {output}")
            failures += 1
        else:
            print(f"FLASHED {title}: update staged; check the iLO update task.")
            print_reboot_notice([update])
    return failures


def queue_selected(args, updates, ilorest_path):
    """Reconcile selected packages with the iLO repository and task queue."""
    packages = [
        {
            "update": update,
            "source_filename": os.path.basename(update["package"]["filename"]),
            "path": os.path.join(args.download_dir, os.path.basename(update["package"]["filename"])),
            "repository": None,
            "task": None,
        }
        for update in updates
    ]

    code, output = run_ilorest(ilorest_path, ["--nocache", "taskqueue", "--json"], args.timeout)
    if code:
        print(f"ERROR: Cannot inspect iLO task queue (ilorest exit {code}): {output}")
        return 1

    try:
        tasks = parse_taskqueue(output)
    except RuntimeError as exc:
        print(f"ERROR: Cannot parse iLO task queue: {exc}")
        return 1

    handled_states = {"pending", "running", "complete", "completed"}
    for package in packages:
        package["task"] = next(
            (
                task for task in tasks
                if task["filename"] == package["source_filename"]
                and task["state"].lower() in handled_states
            ),
            None,
        )

    packages_needing_repository_check = [
        package for package in packages if package["task"] is None
    ]
    repository_components = []
    if packages_needing_repository_check:
        code, output = run_ilorest(ilorest_path, ["--nocache", "listcomp", "--json"], args.timeout)
        if code:
            print(f"ERROR: Cannot inspect the iLO repository "
                  f"(ilorest exit {code}): {output}")
            return 1
        try:
            repository_components = parse_repository_components(output)
        except RuntimeError as exc:
            print(f"ERROR: Cannot parse iLO repository listing: {exc}")
            return 1

    for package in packages_needing_repository_check:
        try:
            package["repository"] = find_repository_component(
                package["update"], repository_components,
            )
        except RuntimeError as exc:
            print(f"ERROR: {exc}")
            return 1
        if package["repository"]:
            package["task"] = next(
                (
                    task for task in tasks
                    if task["filename"] == package["repository"]["filename"]
                    and task["state"].lower() in handled_states
                ),
                None,
            )

    missing = [
        package for package in packages
        if package["task"] is None
        and package["repository"] is None
        and not os.path.isfile(package["path"])
    ]
    no_longer_pending = [
        package for package in packages
        if package["update"].get("must_already_be_queued")
        and package["task"] is None
    ]
    if no_longer_pending:
        names = ", ".join(package["source_filename"] for package in no_longer_pending)
        print("ERROR: These packages are no longer pending and have no matching task-queue "
              f"entry; refusing to requeue them: {names}")
        return 1
    if missing:
        for package in missing:
            print(f"SKIPPED {describe(package['update'])}: package not downloaded (run --download)")
        return 1

    for package in packages:
        update = package["update"]
        filename = package["source_filename"]
        if package["task"]:
            print(f"ALREADY IN TASK QUEUE {filename} [{package['task']['state']}]; skipping")
            continue

        if package["repository"] is None:
            title = describe(update)
            print(f"UPLOADING {title} to iLO repository")
            code, output = run_ilorest(
                ilorest_path,
                ["--nocache", "uploadcomp", "--forceupload", "--component", package["path"]],
                args.flash_timeout,
            )
            if code:
                print(f"FAILED upload {filename}: ilorest exit {code}: {output}")
                return 1
            print(f"UPLOADED {title} to iLO repository")

            code, output = run_ilorest(
                ilorest_path, ["--nocache", "listcomp", "--json"], args.timeout,
            )
            if code:
                print(f"ERROR: Uploaded {filename}, but cannot verify it in the iLO repository "
                      f"(ilorest exit {code}): {output}")
                print("No task was queued for this package.")
                return 1
            try:
                repository_components = parse_repository_components(output)
                package["repository"] = find_repository_component(update, repository_components)
            except RuntimeError as exc:
                print(f"ERROR: Cannot verify uploaded package {filename}: {exc}")
                print("No task was queued for this package.")
                return 1
            if package["repository"] is None:
                print(f"ERROR: {filename} is not represented in the iLO repository after upload.")
                print("No task was queued for this package.")
                print(output)
                return 1
        else:
            print(f"REUSING {package['repository']['filename']} already present in iLO repository")

        repository_filename = package["repository"]["filename"]
        command = ["--nocache", "taskqueue", "create", repository_filename]
        if args.tpmover:
            command.append("--tpmover")
        print(f"QUEUEING {describe(update)}")
        code, output = run_ilorest(ilorest_path, command, args.timeout)
        if code:
            print(f"FAILED queueing {repository_filename}: ilorest exit {code}: {output}")
            print("Previously queued tasks remain in place.")
            return 1
        print(f"QUEUED {repository_filename}")

    code, output = run_ilorest(ilorest_path, ["--nocache", "taskqueue", "--json"], args.timeout)
    if code:
        print(f"ERROR: Firmware tasks were submitted, but the queue could not be verified "
              f"(ilorest exit {code}): {output}")
        return 1

    try:
        tasks = parse_taskqueue(output)
    except RuntimeError as exc:
        print(f"ERROR: Cannot parse iLO task queue after submission: {exc}")
        return 1

    final_states = {}
    for package in packages:
        filenames = {package["source_filename"]}
        if package["repository"]:
            filenames.add(package["repository"]["filename"])
        package["task"] = next(
            (
                task for task in tasks
                if task["filename"] in filenames
                and task["state"].lower() in handled_states
            ),
            None,
        )
        if package["task"]:
            final_states[package["source_filename"]] = package["task"]["state"]

    not_queued = [package["source_filename"] for package in packages if package["task"] is None]
    if not_queued:
        print("ERROR: Could not verify these packages in Pending, Running, or Complete state: "
              + ", ".join(not_queued))
        print(output)
        return 1

    for package in packages:
        filename = package["source_filename"]
        print(f"VERIFIED {filename} [{final_states[filename]}]")

    print(f"UPDATE SCHEDULED: {len(packages)} package(s) confirmed in the task queue "
          "(new tasks added in the requested order).")
    print_reboot_notice(updates, queued=True)
    return 0


def run(args):
    notes = []
    checking = args.check or args.check_local
    try:
        args.ilorest_path = fw.find_ilorest(args.ilorest_path)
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

    if args.firmware:
        updates_by_filename = {update["package"]["filename"]: update for update in selected}
        packages_by_filename = {
            package["filename"]: package for package in remote["repo_packages"]
        }
        unmatched = []
        ordered = []
        for filename in args.firmware:
            update = updates_by_filename.get(filename)
            if update is not None:
                ordered.append(update)
                continue
            package = packages_by_filename.get(filename)
            if package is None or not args.flash or len(args.firmware) < 2:
                unmatched.append(filename)
                continue

            matching_components = [
                item for item in installed
                if item["deviceclass"] == fw.normalize_class(package["deviceclass"])
                and item["targets"].intersection(package["targets"])
            ]
            component = matching_components[0] if matching_components else {
                "name": "Previously queued firmware",
                "version": package["version"],
                "parsed_version": fw.parse_version(package["version"]),
                "targets": package["targets"],
                "deviceclass": package["deviceclass"],
            }
            ordered.append({
                "component": component,
                "package": package,
                "severity": fw.manifest_severity(remote, package),
                "must_already_be_queued": True,
            })
        if unmatched:
            print("ERROR: These are not eligible pending firmware packages: "
                  + ", ".join(unmatched) + "; use filenames printed by --check")
            return 2
        selected = ordered

    if args.flash and not args.firmware:
        for update in selected:
            pkg = update["package"]
            path = os.path.join(args.download_dir, os.path.basename(pkg["filename"]))
            package_state = "downloaded" if os.path.isfile(path) else "not downloaded"
            print(f"FLASH CANDIDATE {describe(update)} (reboot: {pkg['reboot']}; {package_state})")
        print("WARNING: Preview only; nothing was flashed. Use --flash --firmware FILE to flash one package.")
        return 0

    if args.download:
        download_updates = [
            update for update in selected
            if not update.get("must_already_be_queued")
        ]
        failures = download(args, download_updates, remote["repo_url"], notes)
        if failures:
            return 1
    if args.flash:
        if args.firmware and len(args.firmware) > 1:
            return queue_selected(args, selected, args.ilorest_path)
        return 1 if flash_selected(args, selected, args.ilorest_path) else 0
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ilorest-path", default=DEFAULT_ILOREST_PATH, 
                        help="Specify the path to the IloRest executable")
    parser.add_argument("--check", action="store_true",
                        help="Write local.json (installed inventory) and remote.json (HPE catalog and severities)")
    parser.add_argument("--check-local", action="store_true",
                        help="Write only local.json from the iLO inventory (no network)")
    parser.add_argument("--download", action="store_true",
                        help="Download all pending packages, or select packages with repeated --firmware")
    parser.add_argument("--flash", action="store_true",
                        help="List eligible packages; flash one or queue multiple selected packages")
    parser.add_argument("--firmware", action="append", default=None,
                        help="Exact package filename from --check; repeat to select multiple packages in order")
    parser.add_argument("--tpmover", action="store_true",
                        help="Pass ilorest --tpmover when flashing or queueing firmware")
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
    parser.add_argument("--flash-timeout", type=int, default=1800,
                        help="Timeout for each ilorest flash or repository upload in seconds")
    args = parser.parse_args()
    if args.firmware and not (args.download or args.flash):
        parser.error("--firmware requires --download or --flash")
    if args.firmware and len(args.firmware) != len(set(args.firmware)):
        parser.error("--firmware filenames must not be repeated")
    if args.tpmover and (not args.flash or not args.firmware):
        parser.error("--tpmover requires --flash and at least one --firmware")
    if not (args.check or args.check_local or args.download or args.flash):
        parser.error("choose at least one of --check, --check-local, --download, --flash")
    if args.download and args.flash and not args.firmware:
        parser.error("--download --flash requires at least one --firmware")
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
