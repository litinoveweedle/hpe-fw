# hpe-fw

Tools for checking, monitoring and updating firmware on HPE ProLiant servers. The management script compares installed firmware, read using `ilorest`, with HPE’s public Software Delivery Repository (SDR) catalog. It can also download available updates and apply them using `ilorest`. The bundled Nagios/Icinga plugin reports update availability from locally stored data. Both checks can be scheduled to run periodically. The tools use only the Python 3 standard library.

| Script | Role | Network |
| :--- | :--- | :--- |
| `hpe_fw_manage.py` | `--check` (cron) writes `local.json` and `remote.json`; `--download` fetches packages; `--flash` flashes one selected package with `ilorest`. | HPE SDR (not for `--flash`) |
| `check_hpe_fw.py` | Nagios/Icinga plugin. Compares the installed firmware (`local.json`) with the available firmware (`remote.json`). Needs no `ilorest` or iLO access. | **none** |
| `hpe_fw.py` | Shared module used by all of the above. Must be installed next to them. | |

The plugin never contacts HPE, so it stays fast and cannot hit NRPE timeouts or get the host rate-limited. All slow work happens in the check job.

## Features

* **Offline plugin:** reads only two files in `<store-dir>`: `local.json` (installed firmware inventory) and `remote.json` (candidate packages from the HPE catalog and their severities). It never calls `ilorest` or contacts the iLO, so it can run every few minutes and the Nagios user needs only read access to the store. If either file is missing or unreadable the plugin returns `UNKNOWN`; there is no live fallback.
* **Fresh iLO reads:** manager inventory and model queries invoke iLOrest with `--nocache` to avoid using its cached session or data.
* **Staleness detection:** each file records when it was written. If either is older than `--max-age` (default 48 h) turns an otherwise `OK` result into `WARNING` with a `STALE` note, so a stopped cron job is noticed.
* **Severity without large downloads:** the check job takes severity from the catalog, then the package's JSON sidecar, then the `type_of_change` value inside the `.fwpkg` (0 = Optional, 1 = Recommended, 2 = Critical). The last one is read with HTTP Range requests, so only a few hundred KB are fetched, not the whole 30+ MB package. Results are cached per package.
* **Careful matching:** requires both a shared target UUID and an equal HPE device class. Components with target matches but missing class information, or with unsupported version formats, are reported as unresolved instead of guessed.
* **Request caching:** catalog and sidecar requests are cached by URL, written atomically, failures are cached too (404s for the TTL, other errors back off for 15 minutes), and unknown severities are retried at most once a day.

### Plugin states

* `CRITICAL` (Exit `2`): a **Critical** update is available.
* `WARNING` (Exit `1`): a **Recommended** or unknown-severity update is available, an **Optional** one with `--warn-on-optional`, or a file is stale.
* `OK` (Exit `0`): at least one component matched and nothing alertable was found. Components without targets or catalog matches are not assessed.
* `UNKNOWN` (Exit `3`): `local.json` or `remote.json` missing, no components matched, a comparison is unresolved, or an error occurred. Known Critical, Recommended and unknown-severity updates take precedence over unresolved comparisons.

---

## Prerequisites

1. **OS:** Linux running on HPE ProLiant hardware (Gen10 and later; the catalog slug is detected from the model).
2. **Python:** `>= 3.7`.
3. **HPE CLI:** `ilorest`, in the `PATH` of every user that runs these scripts, executable by it and able to access iLO. Only `hpe_fw_manage.py` runs it; the plugin does not.
4. **Network:** `hpe_fw_manage.py` needs outbound HTTPS to `https://downloads.linux.hpe.com`. The plugin does not.

---

## Installation

### 1. Install `ilorest`

* **Via PyPI:** `pip3 install ilorest`
* **Via the HPE SDR repository:** follow the instructions for the `ilorest` project at `https://downloads.linux.hpe.com/sdr/repo/ilorest/`, then install the package with `dnf` or `apt`.

Verify it as `root`:
```bash
ilorest get --select SoftwareInventory. --json
```
The scripts read `Name`, `Version`, `Updateable`, `Oem.Hpe.Targets` and `Oem.Hpe.DeviceClass`. Entries without targets or versions are excluded.

### 2. Install the scripts
Run these commands as `root`. Set `PLUGIN_DIR` to the plugin directory used by your Nagios/Icinga installation; the value below is a common local path.
```bash
cd /usr/local/lib
git clone https://github.com/litinoveweedle/hpe-fw.git
cd hpe-fw
PLUGIN_DIR=/usr/local/lib/nagios/plugins
# On many RHEL-based systems, use /usr/lib64/nagios/plugins instead.
install -d /usr/local/bin "$PLUGIN_DIR"
# Link main script to the default PATH
ln -s /usr/local/lib/hpe-fw/hpe_fw_manage.py /usr/local/bin/hpe_fw_manage
# Link Nagios/Icinga plugin to the appropriate directory
ln -s /usr/local/lib/hpe-fw/check_hpe_fw.py "$PLUGIN_DIR/check_hpe_fw"
```
The command scripts are tracked as executable in Git, so no `chmod` is needed. All files live in `/usr/local/lib/hpe-fw/`, so the shared `hpe_fw.py` is found next to the real scripts even when they are started through the symlinks. The directory must be readable by the `nagios` user. To upgrade an existing clone, run `git -C /usr/local/lib/hpe-fw pull --ff-only` as `root`; this updates the checkout without creating a merge commit. The installation and symlink commands above are for the initial setup.

### 3. Schedule the check job
Run it as a user that can use `ilorest` (usually `root`). The files are written world-readable (`0644`) so the plugin can read them as `nagios`. `--check` does the network work (`remote.json`) and also updates `local.json`. After every boot, `--check-local` is enough to update the inventory right after a firmware installation and reboot, without network access:

```cron
17 */6 * * *  root  /usr/local/bin/hpe_fw_manage --check >/var/log/hpe_fw_manage.log 2>&1
@reboot       root  sleep 300 && /usr/local/bin/hpe_fw_manage --check-local >>/var/log/hpe_fw_manage.log 2>&1
```

After a successful flash with `--flash --firmware`, run `--check-local` once the server has rebooted (the `@reboot` entry does this).

Run it once by hand first:
```bash
/usr/local/bin/hpe_fw_manage --check
```
Example output:
```text
CHECKED inventory: 17 component(s) written to local.json
ProLiant ML30 Gen10 / fwpp-gen10: 206 candidate package(s), 3 pending update(s), 1 unresolved
CHECKED Server Platform Services (SPS) Firmware: 5.1.5.5 -> 05.01.05.216 (DL20ML30Gen10SPS_05.01.05.216.fwpkg) [recommended]
CHECKED System ROM: U44 v3.60 (05/16/2025) -> 3.76_05-28-2026 (U44_3.76_05_28_2026.fwpkg) [optional]
CHECKED iLO 5: 3.13 Apr 24 2025 -> 3.23 (ilo5_323.fwpkg) [recommended]
CHECKED Power Management Controller Firmware: 1.1.4 [up to date]
CHECKED HPE Ethernet 1Gb 2-port 361i Adapter - NIC: matching targets lack device-class information [unresolved]
```
A failed check exits `1` and keeps the previous files. Only packages whose targets match the installed hardware are stored.

Example download run when all three packages are already present:
```bash
/usr/local/bin/hpe_fw_manage --download
```
```text
ProLiant ML30 Gen10 / fwpp-gen10: 3 update(s) pending, 1 unresolved
SKIPPED HPE Ethernet 1Gb 2-port 361i Adapter - NIC: matching targets lack device-class information [unresolved]
REUSED Server Platform Services (SPS) Firmware: 5.1.5.5 -> 05.01.05.216 [recommended] (DL20ML30Gen10SPS_05.01.05.216.fwpkg)
REUSED iLO 5: 3.13 Apr 24 2025 -> 3.23 [recommended] (ilo5_323.fwpkg)
REUSED System ROM: U44 v3.60 (05/16/2025) -> 3.76_05-28-2026 [optional] (U44_3.76_05_28_2026.fwpkg)
```

### 4. Test the plugin as the Nagios user
```bash
sudo -u nagios /usr/local/lib/nagios/plugins/check_hpe_fw
```
```text
WARNING (fwpp-gen10 / fwpp-gen10): 0 Critical, 2 Recommended, 1 Optional, 0 unknown-severity updates; 0 unresolved (4/16 components matched) | critical=0 recommended=2 optional=1 unknown_severity=0 unresolved=0 matched=4 total=16 remote_age=120s local_age=120s
[RECOMMENDED] iLO 5: 3.13 Apr 24 2025 -> 3.23 (Reboot: no, File: ilo5_323.fwpkg)
```
For a component that cannot be matched reliably, use `--ignore` to exclude it explicitly:

```bash
check_hpe_fw --ignore '^HPE Ethernet 1Gb 2-port 361i Adapter - NIC$'
```
Updates whose severity could not be determined show as `[NO SEVERITY]` and give `WARNING`.

---

## Nagios / NRPE Configuration

### Client side (`/etc/nagios/nrpe.cfg` or `/etc/nagios/nrpe.d/hpe_fw.cfg`)
```ini
command[check_hpe_firmware]=/usr/local/lib/nagios/plugins/check_hpe_fw --max-age 172800
```
Restart NRPE: `systemctl restart nrpe` (or `nagios-nrpe-server` on Debian/Ubuntu).

### Monitoring server side (`services.cfg`)
```nagios
define service {
    use                     generic-service
    hostgroup_name          hpe-proliant-servers
    service_description     HPE Firmware Status
    check_command           check_nrpe!check_hpe_firmware
    check_interval          360
    retry_interval          15
    max_check_attempts      3
}
```

---

## CLI Reference

### `check_hpe_fw.py`
| Flag | Default | Description |
| :--- | :--- | :--- |
| `--store-dir` | `/var/lib/hpe_fw` | Directory written by `hpe_fw_manage.py --check`. |
| `--max-age` | `172800` | Manifest age in seconds after which the result is at least `WARNING`. |
| `--warn-on-optional` | `False` | Trigger `WARNING` even if only `Optional` updates exist. |
| `--ignore` | `[]` | Case-insensitive regex of component names to exclude (repeatable). |

### `hpe_fw_manage.py`
At least one action is required. Actions can be combined and always run in the order check, download, flash.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--check` | | Read the inventory and HPE catalog, resolve severities and write `remote.json` and `local.json`. |
| `--check-local` | | Write only `local.json` from the iLO inventory (no network). |
| `--download` | | Download all eligible pending packages from `remote.json`; repeat `--firmware` to select multiple packages in order. Existing files are reused. |
| `--flash` | | Without `--firmware`, list eligible package filenames. With one `--firmware`, flash it using `ilorest flashfwpkg`; repeat `--firmware` to upload and queue multiple packages in the specified order. |
| `--store-dir` | `/var/lib/hpe_fw` | Where `local.json`, `remote.json`, `metadata/`, `cache/` and `packages/` live. |
| `--download-dir` | `<store-dir>/packages` | Where packages are stored. |
| `--firmware` | | Exact package filename shown by `--check`. Repeat to select multiple packages; for `--flash`, their argument order is the queue order. `--download --flash` requires at least one. |
| `--tpmover` | `False` | Pass iLOrest's TPM override option to the flash or task-queue commands. |
| `--ignore` | | Case-insensitive regex of component names to exclude (repeatable). |
| `--min-severity` | | Handle only these severities: `critical`, `recommended`, `optional`, `unknown` (repeatable). |
| `--verify-checksum` | `False` | With `--download`: verify against the SHA-256 in the package's JSON sidecar and skip packages without one. |
| `--gen-slug` | *Auto-detected* | Override the SDR slug (e.g. `fwpp-gen10`). |
| `--repo-url` | *Auto-built* | Full URL to `fwrepo.json` (e.g. an internal mirror). |
| `--cache-ttl` | `3600` | Catalog and sidecar cache lifetime in seconds. |
| `--timeout` | `60` | Timeout in seconds for commands and each HTTPS request. |
| `--flash-timeout` | `1800` | Timeout in seconds for each `ilorest` flash or repository upload. |

A lock file prevents overlapping runs. Exit code `0` on success or in `--flash` preview mode, `1` if a check, download or flash failed, `2` if an action could not start (for example no `remote.json`, an invalid `--firmware`, or `--download --flash` without a selection).

---

## Recommended Manual Upgrade Order

For manual firmware maintenance, this is a general starting order:

1. **iLO (BMC) first.** Update iLO before System ROM (BIOS) when the applicable HPE release notes allow it. A current management controller supports the subsequent firmware update and monitoring workflow.
2. **System ROM and platform firmware.** Update System ROM and related platform firmware—such as SPS or Innovation Engine—after iLO. When the packages are intended to be coordinated, stage them in the same maintenance window and follow the required package order (typically ROM -> SPS).
3. **Storage controllers and I/O devices.** Update Smart Array/storage controllers, NICs, and drive/backplane firmware after the core management and platform firmware.

This order is guidance, not a universal dependency rule. Server-specific HPE advisories, package release notes, and package prerequisites (including `minimum_active_version` bridge requirements) take precedence. The manager does not infer dependencies between components; when queueing multiple packages, the order of repeated `--firmware` arguments is the queue order.

---

## Downloading and flashing firmware

`--download` and `--flash` first read the live inventory and update `local.json`, then compare it with `remote.json` (so run `--check` beforehand or include it in the same invocation). Because the inventory is always current, they never act on outdated versions. `--download` downloads all eligible packages unless `--firmware` selects specific ones. `--flash` without `--firmware` lists eligible packages but does not flash. With one `--firmware`, it uses `ilorest flashfwpkg`; with multiple, it reconciles each package in argument order: packages already recorded as `Pending`, `Running`, or `Complete` are skipped; packages found in the iLO repository are queued by the repository's actual filename; and absent packages are uploaded, verified, then queued. Repository and task-queue state are read as JSON with iLOrest's local cache bypassed. The process is safe to rerun after an interruption; tasks already queued remain where they are, and newly queued tasks follow the requested order. HPE documents that iLOrest appends new tasks to the end of its task queue, so existing queued tasks run first ([taskqueue command](https://servermanagementportal.ext.hpe.com/docs/redfishclients/ilorest-userguide/ilorepositorycommands/#taskqueue-command)). The manager verifies that each selected package is present in `Pending`, `Running`, or `Complete` state. Use `--tpmover` when the server has a TPM. Combining `--download --flash` requires at least one `--firmware`. Run these actions on the server itself, as a user that may use `ilorest`.

```bash
hpe_fw_manage --check --download                              # stage all eligible packages
hpe_fw_manage --download --firmware ilo5_323.fwpkg            # download one package
hpe_fw_manage --flash                                         # list candidates; does not flash
hpe_fw_manage --flash --firmware ilo5_323.fwpkg               # flash one downloaded package
hpe_fw_manage --download --flash --firmware ilo5_323.fwpkg    # download and flash one package
hpe_fw_manage --flash --firmware U44_3.76_05_28_2026.fwpkg \
  --firmware DL20ML30Gen10SPS_05.01.05.216.fwpkg              # queue ROM, then SPS
hpe_fw_manage --flash --firmware U44_3.76_05_28_2026.fwpkg \
  --firmware DL20ML30Gen10SPS_05.01.05.216.fwpkg --tpmover    # queue both with TPM override
```

Example iLO 5 flash preview and single-package flash:
```text
root@smart:/# hpe_fw_manage --flash
ProLiant ML30 Gen10 / fwpp-gen10: 3 update(s) pending, 1 unresolved
SKIPPED HPE Ethernet 1Gb 2-port 361i Adapter - NIC: matching targets lack device-class information [unresolved]
FLASH CANDIDATE iLO 5: 3.13 Apr 24 2025 -> 3.23 [recommended] (ilo5_323.fwpkg) (reboot: no; downloaded)
FLASH CANDIDATE Server Platform Services (SPS) Firmware: 5.1.5.5 -> 05.01.05.216 [recommended] (DL20ML30Gen10SPS_05.01.05.216.fwpkg) (reboot: yes; downloaded)
FLASH CANDIDATE System ROM: U44 v3.60 (05/16/2025) -> 3.76_05-28-2026 [optional] (U44_3.76_05_28_2026.fwpkg) (reboot: yes; downloaded)
WARNING: Preview only; nothing was flashed. Use --flash --firmware FILE to flash one package.
root@smart:/# hpe_fw_manage --flash --firmware ilo5_323.fwpkg
ProLiant ML30 Gen10 / fwpp-gen10: 3 update(s) pending, 1 unresolved
SKIPPED HPE Ethernet 1Gb 2-port 361i Adapter - NIC: matching targets lack device-class information [unresolved]
FLASHING iLO 5: 3.13 Apr 24 2025 -> 3.23 [recommended] (ilo5_323.fwpkg) (reboot: no)
FLASHED iLO 5: 3.13 Apr 24 2025 -> 3.23 [recommended] (ilo5_323.fwpkg): update staged; check the iLO update task.
No server reboot is required according to package metadata.
root@smart:/#
```

Safety rules (each skipped update prints the reason):

* Only components matched by target **and** device class are handled; unresolved ones are never flashed.
* Only `.fwpkg` packages are handled; `.rpm` packages are skipped. The iLO's `Updateable` flag is not checked; the iLO itself accepts or rejects the flash.
* Every `--firmware` value normally must exactly match an eligible pending package filename shown by `--check`; repeated values must be unique. For multi-package retries, a package that is no longer pending is accepted only if a matching task is already recorded; otherwise the command refuses to requeue it. Task-queue and repository state are read as JSON. A repository entry is matched by firmware version, device class, and target IDs, and its actual repository filename is used to create the task (iLO may rename an uploaded package). Local package files are required only for packages absent from both and are checked before uploads begin. In argument order, packages already recorded as Pending/Running/Complete are skipped; packages already in the repository are queued without upload; otherwise the package is uploaded and verified before queueing. Rerunning the command reconciles rather than duplicating tasks. If an upload or queue operation fails partway through, earlier queued tasks remain in place.
* Single-package `--flash --firmware FILE` skips a package that is not yet in the package directory; use `--download --flash --firmware FILE` to download and flash it. Multi-package queueing also requires all selected packages to be downloaded first.
* New iLO task-queue entries are appended after existing tasks. The manager verifies the selected packages are present in `Pending`, `Running`, or `Complete` state.
* After a successful single-package flash or multi-package queue, the manager explicitly reports whether the manifest says a server reboot is required. If the reboot requirement is unknown, it tells the operator to check the package information before rebooting.
* Downloads are not checksum-verified by default, because most packages have no published SHA-256. Use `--verify-checksum` to require it.
* If the newest package requires a higher `minimum_active_version` than is installed, the
  manager selects the highest available package whose requirement is met. It labels this as
  a bridge and does not attempt later steps in the same run. After the bridge update is
  successfully applied (and rebooted if required), run `--check` again to select the next
  eligible package. If no eligible bridge package exists, the component is reported as
  unresolved and is not downloaded or flashed.

After flashing, check the iLO update task and reboot if the update requires it.

---

## Troubleshooting

* **`UNKNOWN: .../remote.json not found` (or `local.json`):** `hpe_fw_manage.py --check` has not run yet, or the plugin user cannot read `--store-dir`.
* **`STALE: remote.json refreshed ...` / `STALE: local.json refreshed ...`:** the cron job stopped or keeps failing. Run `hpe_fw_manage.py --check` by hand and read its output.
* **`UNKNOWN: ilorest not found ...` or an iLO access error from `hpe_fw_manage.py`:** check `PATH` and that `ilorest` can run and access iLO as the user running it; local access may require root.
* **Plugin still shows old versions after a flash:** `local.json` is only updated by `hpe_fw_manage.py`; run `--check-local` after the reboot.
* **`[NO SEVERITY]`:** neither the catalog, the sidecar nor the package XML gave a severity (see the `metadata/<package>.json` file in the store). It is retried once a day.
* **Behind an HTTP proxy:** export `https_proxy` for `hpe_fw_manage.py`; `urllib.request` honors the standard proxy variables.
