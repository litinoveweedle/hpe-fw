"""Shared HPE firmware helpers: ilorest inventory, SDR catalog, matching and severity."""

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile

# HPE SDR URL components (split to keep URLs intact)
SDR_HOST = "https://downloads.linux.hpe.com"
SDR_REPO_ROOT = "/SDR/repo/"
FWREPO_SUFFIX = "/current/fwrepodata/fwrepo.json"


def find_ilorest(ilorest_path):
    if ilorest_path:
        """Check that ilorest_path exists and is executable or raise RuntimeError."""
        path = shutil.which(ilorest_path)
        if not path:
            raise RuntimeError("ilorest executable ilorest_path not found or not executable")
        return path
    else:
        """Return the ilorest executable found in PATH, or raise RuntimeError."""
        path = shutil.which("ilorest")
        if not path:
            raise RuntimeError("ilorest not found or not executable in PATH")
        return path

    """Return the ilorest executable found in PATH, or raise RuntimeError."""
    path = shutil.which("ilorest")
    if not path:
        raise RuntimeError("ilorest not found or not executable in PATH")
    return path


def parse_version(ver_str):
    """Parse known numeric HPE version formats, rejecting ambiguous values."""
    if not isinstance(ver_str, str):
        return None
    match = re.fullmatch(
        r"(?:[A-Za-z0-9]+\s+[vV])?(\d+(?:\.\d+)*)"
        r"(?:\s*\(\d{1,2}/\d{1,2}/\d{4}\)|"
        r"\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{4}|"
        r"_\d{1,2}-\d{1,2}-\d{4})?",
        ver_str.strip(),
    )
    if not match:
        return None
    parts = [int(part) for part in match.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def run_command_json(cmd_list, timeout=60):
    """Run a CLI command and parse JSON starting from the first '{' or '['."""
    try:
        proc = subprocess.run(
            cmd_list,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=True,
        )
    except FileNotFoundError:
        raise RuntimeError(f"Command not found: '{cmd_list[0]}'")
    except OSError as exc:
        raise RuntimeError(f"Cannot execute '{cmd_list[0]}': {exc}")
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or exc.stdout or "").strip()
        raise RuntimeError(f"Command '{' '.join(cmd_list)}' failed (exit {exc.returncode}): {err}")
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Command '{' '.join(cmd_list)}' timed out after {timeout}s")

    raw = proc.stdout.strip()
    start_idx = min([idx for idx in (raw.find("{"), raw.find("[")) if idx != -1], default=-1)
    if start_idx == -1:
        raise RuntimeError(f"No JSON output returned by '{' '.join(cmd_list)}'")

    try:
        return json.loads(raw[start_idx:])
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON from '{' '.join(cmd_list)}': {exc}")


def get_local_inventory(ilorest_path, timeout=60):
    """Get installed firmware inventory using HPE ilorest."""
    return run_command_json(
        [ilorest_path, "--nocache", "get", "--select", "SoftwareInventory.", "--json"],
        timeout=timeout,
    )


def parse_gen_slug_from_model(model_str):
    """Convert 'ProLiant ML30 Gen10' or 'DL380 Gen10 Plus' -> 'fwpp-gen10'."""
    if not model_str:
        return None
    m = re.search(r"\bGen\s*(\d+)\b", str(model_str), re.IGNORECASE)
    return f"fwpp-gen{m.group(1)}" if m else None


ERROR_RETRY_SECONDS = 900


def fetch_json(url, cache_dir, cache_ttl, timeout, notes):
    """Fetch JSON through a URL-specific cache that also remembers failures.

    A 404 is cached for cache_ttl, other failures back off for ERROR_RETRY_SECONDS,
    so a broken or missing URL is not requested on every check run.
    """
    cache_file = None
    entry = {}
    if cache_dir:
        key = hashlib.sha256(url.encode("utf-8")).hexdigest()
        cache_file = os.path.join(cache_dir, f"hpe_fw_{key}.json")
        if os.path.exists(cache_file):
            try:
                with open(cache_file, "r", encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict) and isinstance(loaded.get("fetched"), (int, float)):
                    entry = loaded
            except (OSError, ValueError) as exc:
                notes.append(f"Cache read failed for {url}: {exc}")

    now = time.time()
    data = entry.get("data")
    age = max(0, int(now - entry.get("fetched", now)))
    if data is not None and age < cache_ttl:
        return data
    if now < entry.get("retry_after", 0):
        if data is not None:
            notes.append(f"Using stale cache for {url} ({age}s old): {entry.get('error')}")
            return data
        raise RuntimeError(f"Failed to fetch {url}: {entry.get('error')} (cached failure)")

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Nagios-HPE-FWCheck/1.4"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        new_entry = {"fetched": now, "data": data}
        error = None
    except (OSError, ValueError, UnicodeError) as exc:
        error = str(exc)
        backoff = cache_ttl if getattr(exc, "code", None) == 404 else ERROR_RETRY_SECONDS
        new_entry = {
            "fetched": entry.get("fetched", now),
            "data": entry.get("data"),
            "error": error,
            "retry_after": now + backoff,
        }

    if cache_file:
        temp_path = None
        try:
            os.makedirs(cache_dir, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=cache_dir, delete=False) as fh:
                temp_path = fh.name
                json.dump(new_entry, fh)
            os.replace(temp_path, cache_file)
        except OSError as exc:
            notes.append(f"Cache write failed for {url}: {exc}")
        finally:
            if temp_path and os.path.exists(temp_path):
                try:
                    os.unlink(temp_path)
                except OSError as exc:
                    notes.append(f"Cache cleanup failed for {temp_path}: {exc}")

    if error is None:
        return data
    if new_entry["data"] is not None:
        notes.append(f"Using stale cache for {url} ({age}s old): {error}")
        return new_entry["data"]
    raise RuntimeError(f"Failed to fetch {url}: {error}")


def detect_generation_slug(ilorest_path, timeout=30, notes=None):
    """Detect the server generation from its iLO model or local DMI."""
    errors = []
    try:
        cmd = [ilorest_path, "--nocache", "get", "Model", "--select", "ComputerSystem.", "--json"]
        cs_data = run_command_json(cmd, timeout=timeout)
        model_str = ""
        if isinstance(cs_data, list) and cs_data and isinstance(cs_data[0], dict):
            model_str = str(cs_data[0].get("Model", ""))
        elif isinstance(cs_data, dict):
            model_str = str(cs_data.get("Model", ""))
        else:
            model_str = json.dumps(cs_data)
        slug = parse_gen_slug_from_model(model_str)
        if slug:
            return model_str.strip() or slug, slug
    except RuntimeError as exc:
        errors.append(str(exc))

    dmi_path = "/sys/class/dmi/id/product_name"
    try:
        with open(dmi_path, "r", encoding="utf-8") as fh:
            product_name = fh.read().strip()
        slug = parse_gen_slug_from_model(product_name)
        if slug:
            if notes is not None:
                notes.extend(f"Using DMI fallback: {error}" for error in errors)
            return product_name, slug
    except OSError as exc:
        errors.append(f"Cannot read DMI model: {exc}")

    detail = f" ({'; '.join(errors)})" if errors else ""
    raise RuntimeError(f"Could not auto-detect HPE generation; specify --gen-slug{detail}")

def normalize_targets(targets):
    if isinstance(targets, str):
        targets = [targets]
    if not isinstance(targets, (list, tuple, set)):
        return set()
    return {target.strip().lower() for target in targets if isinstance(target, str) and target.strip()}


def normalize_class(value):
    return value.strip().lower() if isinstance(value, str) else ""


def normalize_minimum_version(value):
    """The catalog uses the string 'null' when there is no minimum version."""
    text = str(value or "").strip()
    return "" if text.lower() in ("null", "none", "n/a") else text


def extract_installed_items(inventory_data):
    """Extract normalized component names, versions, and target GUIDs from ilorest JSON."""
    items = []
    entries = inventory_data if isinstance(inventory_data, list) else (
        list(inventory_data.values()) if isinstance(inventory_data, dict) else []
    )
    for entry in entries:
        sub_entries = entry if isinstance(entry, list) else [entry]
        for comp in sub_entries:
            if not isinstance(comp, dict):
                continue
            name = comp.get("Name") or comp.get("Description") or comp.get("DeviceName") or "Unknown Component"
            version = comp.get("Version") or comp.get("CurrentVersion") or comp.get("FirmwareVersion") or ""
            oem = comp.get("Oem")
            hpe = oem.get("Hpe") if isinstance(oem, dict) else None
            nested_targets = hpe.get("Targets") if isinstance(hpe, dict) else None
            targets = nested_targets or comp.get("Targets") or comp.get("Target") or comp.get("DeviceID") or []
            targets = normalize_targets(targets)
            if targets and version:
                items.append({
                    "name": str(name),
                    "version": str(version),
                    "parsed_version": parse_version(version),
                    "targets": targets,
                    "deviceclass": normalize_class(hpe.get("DeviceClass")) if isinstance(hpe, dict) else "",
                    "updateable": comp.get("Updateable"),
                })
    return items


def extract_repo_packages(fwrepo_data):
    """Extract normalized online package metadata from fwrepo.json."""
    packages = []
    if isinstance(fwrepo_data, dict):
        entries = fwrepo_data.items()
    elif isinstance(fwrepo_data, list):
        entries = (("", pkg) for pkg in fwrepo_data)
    else:
        return packages
    for filename, pkg in entries:
        if not isinstance(pkg, dict):
            continue
        targets = normalize_targets(pkg.get("target") or pkg.get("Targets") or pkg.get("Devices"))
        ver = pkg.get("version") or pkg.get("Version") or ""
        if not targets or not ver:
            continue
        filename = str(pkg.get("Filename") or filename)
        packages.append({
            "filename": filename,
            "version": str(ver),
            "parsed_version": parse_version(ver),
            "deviceclass": normalize_class(pkg.get("deviceclass") or pkg.get("DeviceClass")),
            "criticality": str(pkg.get("criticality") or pkg.get("Criticality") or "").strip().lower(),
            "reboot": str(pkg.get("reboot_required") or pkg.get("Activates") or "Unknown"),
            "targets": targets,
            "minimum_active_version": normalize_minimum_version(pkg.get("minimum_active_version")),
        })
    return packages


def repo_file_url(repo_url, filename):
    """URL of a file stored next to the catalog's fwrepodata directory."""
    quoted = urllib.parse.quote(filename, safe="")
    path = urllib.parse.urlsplit(repo_url).path
    relative = "../" + quoted if path.endswith("/fwrepodata/fwrepo.json") else quoted
    return urllib.parse.urljoin(repo_url, relative)


def sidecar_url(package, repo_url):
    """URL of the package's JSON sidecar, or None when it has none."""
    filename = package["filename"]
    if not filename.endswith(".fwpkg") or os.path.basename(filename) != filename:
        return None
    return repo_file_url(repo_url, filename[:-6] + ".json")


def package_severity(package, repo_url, cache_dir, cache_ttl, timeout, notes):
    """Get HPE severity from catalog or package sidecar, when available."""
    valid = {"critical", "recommended", "optional"}
    severity = package["criticality"]
    if severity in valid:
        return severity, ""

    url = sidecar_url(package, repo_url)
    if not url:
        return "unknown", "no package metadata available"
    try:
        metadata = fetch_json(url, cache_dir, cache_ttl, timeout, notes)
    except RuntimeError as exc:
        return "unknown", str(exc)
    if isinstance(metadata, dict) and isinstance(metadata.get("Package"), dict):
        value = metadata["Package"].get("UpgradeRequirements")
        if isinstance(value, str) and value.strip().lower() in valid:
            return value.strip().lower(), ""
    return "unknown", f"severity not present in {url}"


def compile_ignore_patterns(patterns):
    """Compile case-insensitive --ignore regexes; raises re.error when invalid."""
    return [re.compile(pat, re.IGNORECASE) for pat in patterns]


def filter_ignored(items, ignore_patterns):
    return [i for i in items if not any(p.search(i["name"]) for p in ignore_patterns)]


def resolve_repo(ilorest_path, gen_slug, repo_url, timeout, notes):
    """Return (model_label, slug, catalog_url) from overrides or server detection."""
    if repo_url:
        return "Custom URL", "custom", repo_url
    if gen_slug:
        slug = gen_slug.strip("/")
        return slug, slug, f"{SDR_HOST}{SDR_REPO_ROOT}{slug}{FWREPO_SUFFIX}"
    model_label, slug = detect_generation_slug(ilorest_path, timeout=timeout, notes=notes)
    return model_label, slug, f"{SDR_HOST}{SDR_REPO_ROOT}{slug}{FWREPO_SUFFIX}"


def analyze(installed_items, repo_packages, severity_fn):
    """Match installed components to catalog packages and find available updates.

    severity_fn(package) returns (severity, reason). Returns
    {"updates": [...], "unresolved": [...], "current": [...], "matched": int}. Each update
    holds the component, the newest currently eligible package and its severity ("unknown"
    when unavailable). When a newer package requires a higher active version, the update
    also includes that package as "bridge_target". "current" lists matched components that
    need no update.
    """
    updates, unresolved, current, matched = [], [], [], 0
    for inst in installed_items:
        target_matches = [p for p in repo_packages if inst["targets"].intersection(p["targets"])]
        if not target_matches:
            continue
        if not inst["deviceclass"] or any(not p["deviceclass"] for p in target_matches):
            unresolved.append(f"{inst['name']}: matching targets lack device-class information")
            continue
        matching_pkgs = [p for p in target_matches if p["deviceclass"] == inst["deviceclass"]]
        if not matching_pkgs:
            continue
        matched += 1
        if inst["parsed_version"] is None or any(p["parsed_version"] is None for p in matching_pkgs):
            unresolved.append(f"{inst['name']}: unsupported version format; cannot compare reliably")
            continue
        newer = [p for p in matching_pkgs if p["parsed_version"] > inst["parsed_version"]]
        if not newer:
            current.append(inst)
            continue

        latest = max(newer, key=lambda p: (p["parsed_version"], p["filename"].endswith(".fwpkg")))
        eligible = []
        blocked_minima = set()
        invalid_minima = set()
        for package in newer:
            minimum = package.get("minimum_active_version", "")
            parsed_minimum = parse_version(minimum) if minimum else None
            if minimum and parsed_minimum is None:
                invalid_minima.add(minimum)
            elif parsed_minimum is None or parsed_minimum <= inst["parsed_version"]:
                eligible.append(package)
            else:
                blocked_minima.add(minimum)

        if not eligible:
            if blocked_minima:
                requirements = ", ".join(sorted(blocked_minima))
                unresolved.append(
                    f"{inst['name']}: available updates require active version {requirements}; "
                    "no eligible bridge package found"
                )
            else:
                requirements = ", ".join(sorted(invalid_minima))
                unresolved.append(
                    f"{inst['name']}: available updates have unparseable minimum_active_version "
                    f"({requirements}); cannot choose a safe package"
                )
            continue

        selected = max(
            eligible,
            key=lambda p: (p["parsed_version"], p["filename"].endswith(".fwpkg")),
        )
        severity, reason = severity_fn(selected)
        bridge_target = latest if latest["parsed_version"] > selected["parsed_version"] else None
        updates.append({
            "component": inst,
            "package": selected,
            "severity": severity,
            "reason": reason,
            "bridge_target": bridge_target,
        })
    return {"updates": updates, "unresolved": unresolved, "current": current, "matched": matched}


def bridge_note(update):
    """Describe the later package gated by a minimum active version, if any."""
    target = update.get("bridge_target")
    if not target:
        return ""
    minimum = target.get("minimum_active_version", "")
    requirement = f"; requires active {minimum}" if minimum else ""
    return f" (bridge to {target['version']}{requirement})"


def sha256_for_package(package, repo_url, cache_dir, cache_ttl, timeout, notes):
    """SHA-256 published in the package sidecar, or None when unavailable."""
    url = sidecar_url(package, repo_url)
    if not url:
        return None
    try:
        metadata = fetch_json(url, cache_dir, cache_ttl, timeout, notes)
    except RuntimeError:
        return None
    files = metadata.get("Package", {}).get("Files") if isinstance(metadata, dict) else None
    for entry in files if isinstance(files, list) else []:
        if isinstance(entry, dict) and entry.get("Name") == package["filename"]:
            value = entry.get("SHA256Sum")
            if isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value.strip()):
                return value.strip().lower()
    return None


def download_package(url, dest_path, expected_sha256, timeout):
    """Download url to dest_path atomically; delete it and raise when the checksum differs.

    Returns the SHA-256 of the downloaded file, or None when an existing file was reused.
    An existing file is reused when no checksum is expected or when it matches.
    """
    if os.path.exists(dest_path) and (not expected_sha256 or file_sha256(dest_path) == expected_sha256):
        return None
    directory = os.path.dirname(os.path.abspath(dest_path))
    os.makedirs(directory, exist_ok=True)
    digest = hashlib.sha256()
    fd, temp_path = tempfile.mkstemp(dir=directory, suffix=".part")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "HPE-FWUpdate/1.0"})
        with os.fdopen(fd, "wb") as out, urllib.request.urlopen(req, timeout=timeout) as resp:
            for chunk in iter(lambda: resp.read(1024 * 1024), b""):
                digest.update(chunk)
                out.write(chunk)
        result = digest.hexdigest()
        if expected_sha256 and result != expected_sha256:
            raise RuntimeError(f"Checksum mismatch for {url}: expected {expected_sha256}, got {result}")
        os.replace(temp_path, dest_path)
    except OSError as exc:
        raise RuntimeError(f"Failed to download {url}: {exc}") from exc
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
    return result


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


SEVERITY_BY_TYPE_OF_CHANGE = {"0": "optional", "1": "recommended", "2": "critical"}
UNKNOWN_RETRY_SECONDS = 86400
REMOTE_NAME = "remote.json"
LOCAL_NAME = "local.json"
REMOTE_SCHEMA = 1
LOCAL_SCHEMA = 1


class HttpRangeFile:
    """Minimal seekable file over HTTP Range requests, so a ZIP member can be read
    without downloading the whole archive."""

    BLOCK = 256 * 1024
    MAX_REQUESTS = 12

    def __init__(self, url, timeout):
        self.url, self.timeout, self.pos, self.requests = url, timeout, 0, 0
        self.blocks = {}
        self.tail, self.size = self._fetch(f"bytes=-{self.BLOCK}")
        self.tail_start = self.size - len(self.tail)

    def _fetch(self, byte_range):
        if self.requests >= self.MAX_REQUESTS:
            raise RuntimeError(f"Too many range requests for {self.url}")
        self.requests += 1
        req = urllib.request.Request(self.url, headers={"Range": byte_range, "User-Agent": "HPE-FWRefresh/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                match = re.fullmatch(r"bytes \d+-\d+/(\d+)", resp.headers.get("Content-Range", ""))
                if resp.status != 206 or not match:
                    raise RuntimeError(f"{self.url} does not support range requests")
                return resp.read(), int(match.group(1))
        except OSError as exc:
            raise RuntimeError(f"Failed to fetch {self.url}: {exc}") from exc

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        base = {0: 0, 1: self.pos, 2: self.size}[whence]
        self.pos = max(0, base + offset)
        return self.pos

    def _chunk(self, pos):
        if pos >= self.tail_start:
            return self.tail_start, self.tail
        index = pos // self.BLOCK
        if index not in self.blocks:
            if len(self.blocks) >= 4:
                self.blocks.clear()
            start = index * self.BLOCK
            end = min(start + self.BLOCK, self.tail_start) - 1
            self.blocks[index], _ = self._fetch(f"bytes={start}-{end}")
        return index * self.BLOCK, self.blocks[index]

    def read(self, n=-1):
        n = self.size - self.pos if n is None or n < 0 else min(n, self.size - self.pos)
        parts = []
        while n > 0:
            start, data = self._chunk(self.pos)
            piece = data[self.pos - start:self.pos - start + n]
            if not piece:
                raise RuntimeError(f"Short range response from {self.url}")
            parts.append(piece)
            self.pos += len(piece)
            n -= len(piece)
        return b"".join(parts)


def package_xml_severity(package, repo_url, timeout):
    """Read the package's own type_of_change from the XML inside the .fwpkg (range requests)."""
    filename = package["filename"]
    url = repo_file_url(repo_url, filename)
    try:
        with zipfile.ZipFile(HttpRangeFile(url, timeout)) as archive:
            xml_names = [n for n in archive.namelist() if n.endswith(".xml") and "/" not in n]
            wanted = filename[:-6] + ".xml"
            name = wanted if wanted in xml_names else (xml_names[0] if xml_names else None)
            if not name or archive.getinfo(name).file_size > 5 * 1024 * 1024:
                return "unknown", "no usable XML metadata in package"
            text = archive.read(name).decode("utf-8", errors="replace")
    except (zipfile.BadZipFile, KeyError, EOFError) as exc:
        return "unknown", f"cannot read package metadata: {exc}"
    except RuntimeError as exc:
        return "unknown", str(exc)

    history = text.find("<revision_history")
    match = re.search(r'<version\s+value="([^"]*)"[^>]*?type_of_change="(\d+)"', text)
    if not match or (0 <= history < match.start()):
        return "unknown", "no type_of_change in package XML"
    if parse_version(match.group(1)) != package["parsed_version"]:
        return "unknown", "package XML version does not match the catalog"
    severity = SEVERITY_BY_TYPE_OF_CHANGE.get(match.group(2))
    return (severity, "") if severity else ("unknown", f"unknown type_of_change {match.group(2)}")


def resolve_severity(package, repo_url, store_dir, cache_ttl, timeout, notes):
    """Severity from the catalog, the sidecar, or the package XML, cached per package."""
    meta_path = None
    if store_dir and os.path.basename(package["filename"]) == package["filename"]:
        meta_path = os.path.join(store_dir, "metadata", package["filename"] + ".json")
        try:
            with open(meta_path, "r", encoding="utf-8") as fh:
                meta = json.load(fh)
            fresh = time.time() - meta["checked_at"] < UNKNOWN_RETRY_SECONDS
            if meta["severity"] in SEVERITY_BY_TYPE_OF_CHANGE.values() or fresh:
                return meta["severity"], meta.get("reason", "")
        except (OSError, ValueError, KeyError, TypeError):
            pass

    cache_dir = os.path.join(store_dir, "cache") if store_dir else ""
    severity, reason = package_severity(package, repo_url, cache_dir, cache_ttl, timeout, notes)
    if severity == "unknown" and package["filename"].endswith(".fwpkg"):
        severity, xml_reason = package_xml_severity(package, repo_url, timeout)
        reason = xml_reason if severity == "unknown" else ""

    if meta_path:
        atomic_write_json(meta_path, {"severity": severity, "reason": reason, "checked_at": time.time()}, notes)
    return severity, reason


def atomic_write_json(path, data, notes=None, mode=0o644):
    """Write JSON atomically; returns False (and records a note) on failure."""
    temp_path = None
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=os.path.dirname(path), delete=False) as fh:
            temp_path = fh.name
            json.dump(data, fh)
        os.chmod(temp_path, mode)
        os.replace(temp_path, path)
        return True
    except OSError as exc:
        if notes is not None:
            notes.append(f"Cannot write {path}: {exc}")
        return False
    finally:
        if temp_path and os.path.exists(temp_path):
            os.unlink(temp_path)


def package_to_record(package):
    record = {k: package[k] for k in ("filename", "version", "deviceclass", "reboot", "minimum_active_version")}
    record["targets"] = sorted(package["targets"])
    return record


def record_to_package(record):
    return {
        "filename": record["filename"],
        "version": record["version"],
        "parsed_version": parse_version(record["version"]),
        "deviceclass": normalize_class(record.get("deviceclass")),
        "criticality": "",
        "reboot": str(record.get("reboot", "Unknown")),
        "minimum_active_version": record.get("minimum_active_version", ""),
        "targets": normalize_targets(record.get("targets")),
    }


def installed_to_record(item):
    record = {k: item[k] for k in ("name", "version", "deviceclass", "updateable")}
    record["targets"] = sorted(item["targets"])
    return record


def record_to_installed(record):
    return {
        "name": str(record["name"]),
        "version": str(record["version"]),
        "parsed_version": parse_version(record["version"]),
        "targets": normalize_targets(record["targets"]),
        "deviceclass": normalize_class(record.get("deviceclass")),
        "updateable": record.get("updateable"),
    }


def manifest_severity(manifest, package):
    severity = manifest["severities"].get(package["filename"])
    return severity if severity in ("critical", "recommended", "optional") else "unknown"


def read_manifest(store_dir, name, schema, list_keys, dict_keys=()):
    """Load and validate a store JSON file; raises RuntimeError when missing or invalid."""
    path = os.path.join(store_dir, name)
    fix = "run hpe_fw_manage.py " + ("--check-local" if name == LOCAL_NAME else "--check")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    except FileNotFoundError:
        raise RuntimeError(f"{path} not found; {fix}")
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"Cannot read {path}: {exc}")
    if (not isinstance(manifest, dict) or manifest.get("schema") != schema
            or not isinstance(manifest.get("refreshed_at"), (int, float))
            or any(not isinstance(manifest.get(k), list) for k in list_keys)
            or any(not isinstance(manifest.get(k), dict) for k in dict_keys)):
        raise RuntimeError(f"{path} has an unsupported format; {fix}")
    return manifest, path, fix


def read_remote_manifest(store_dir):
    """Available packages and severities written by --check."""
    manifest, path, fix = read_manifest(store_dir, REMOTE_NAME, REMOTE_SCHEMA, ("packages",), ("severities",))
    try:
        manifest["repo_packages"] = [record_to_package(r) for r in manifest["packages"]]
    except (KeyError, TypeError, AttributeError) as exc:
        raise RuntimeError(f"{path} is corrupt ({exc}); {fix}")
    return manifest


def read_local_manifest(store_dir):
    """Installed firmware inventory written by --check or --check-local."""
    manifest, path, fix = read_manifest(store_dir, LOCAL_NAME, LOCAL_SCHEMA, ("installed",))
    try:
        manifest["installed_items"] = [record_to_installed(r) for r in manifest["installed"]]
    except (KeyError, TypeError, AttributeError) as exc:
        raise RuntimeError(f"{path} is corrupt ({exc}); {fix}")
    return manifest
