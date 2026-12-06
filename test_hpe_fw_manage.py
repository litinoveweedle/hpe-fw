import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import hpe_fw as fw
import hpe_fw_manage as manage

PAYLOAD = b"firmware"
SHA = hashlib.sha256(PAYLOAD).hexdigest()


def ilorest_json(data):
    return "Discovering data...Done\n" + json.dumps(data)


def repository_record(filename, version, deviceclass, targets):
    return {
        "Filename": filename,
        "Filepath": filename,
        "Version": version,
        "DeviceClass": deviceclass,
        "Targets": targets,
    }


def component(name="iLO", version="3.13"):
    return [{"Name": name, "Version": version, "Oem": {"Hpe": {"Targets": ["abc"], "DeviceClass": "ilo"}}},
            {"Name": "Other", "Version": "1", "Oem": {"Hpe": {"Targets": ["zzz"], "DeviceClass": "other"}}}]


def package(name="ilo.fwpkg", version="3.14", **extra):
    return {name: {"target": ["abc"], "version": version, "deviceclass": "ilo", "reboot_required": "no", **extra},
            "unrelated.fwpkg": {"target": ["nope"], "version": "9", "deviceclass": "x"}}


def sidecar(sha=SHA, name="ilo.fwpkg"):
    return {"Package": {"UpgradeRequirements": "Recommended", "Files": [{"Name": name, "SHA256Sum": sha}]}}


class ManageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = self.tmp.name
        self.addCleanup(self.tmp.cleanup)

    def run_manage(self, *extra, inventory=None, catalog=None, side=None, payload=PAYLOAD,
                   severity=("recommended", ""), flash_result=(0, "")):
        output = io.StringIO()
        inventory = inventory or component()
        catalog = package() if catalog is None else catalog
        response = mock.MagicMock()
        response.__enter__.return_value.read.side_effect = [payload, b""]

        def fetch(url, *a):
            if catalog is False:
                raise RuntimeError("offline")
            return catalog if url.endswith("fwrepo.json") else (side or sidecar())

        args = ["hpe_fw_manage.py", "--gen-slug", "fwpp-gen10", "--store-dir", self.store, *extra]
        with mock.patch.object(sys, "argv", args), \
             mock.patch.object(fw.shutil, "which", return_value="/usr/sbin/ilorest"), \
             mock.patch.object(fw, "get_local_inventory", return_value=inventory), \
             mock.patch.object(fw, "fetch_json", side_effect=fetch), \
             mock.patch.object(fw, "resolve_severity", return_value=severity), \
             mock.patch.object(fw.urllib.request, "urlopen", return_value=response) as urlopen, \
             mock.patch.object(manage, "flash", return_value=flash_result) as flash, \
             contextlib.redirect_stdout(output):
            code = manage.main()
        return code, output.getvalue(), urlopen, flash

    def packages(self):
        directory = os.path.join(self.store, "packages")
        return os.listdir(directory) if os.path.isdir(directory) else []

    def refresh(self):
        return self.run_manage("--check")

    def test_requires_an_action(self):
        with mock.patch.object(sys, "argv", ["hpe_fw_manage.py"]), \
             contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            manage.main()

    def test_refresh_writes_manifest_with_candidates_and_pending_severities(self):
        code, output, _, _ = self.refresh()
        manifest = fw.read_remote_manifest(self.store)
        local = fw.read_local_manifest(self.store)
        self.assertEqual(code, 0)
        self.assertEqual([p["filename"] for p in manifest["repo_packages"]], ["ilo.fwpkg"])
        self.assertEqual(manifest["severities"], {"ilo.fwpkg": "recommended"})
        self.assertEqual([(i["name"], i["version"]) for i in local["installed_items"]],
                         [("iLO", "3.13"), ("Other", "1")])
        self.assertIn("CHECKED iLO: 3.13 -> 3.14 (ilo.fwpkg) [recommended]", output)

    def test_check_lists_up_to_date_components(self):
        code, output, _, _ = self.run_manage("--check", inventory=component(version="3.14"))
        self.assertIn("CHECKED iLO: 3.14 [up to date]", output)

    def test_refresh_lists_unresolved_components(self):
        inventory = [{"Name": "NIC", "Version": "1", "Oem": {"Hpe": {"Targets": ["abc"]}}}]
        code, output, _, _ = self.run_manage("--check", inventory=inventory)
        self.assertEqual(code, 0)
        self.assertIn("CHECKED NIC: matching targets lack device-class information [unresolved]", output)

    def test_failed_refresh_keeps_previous_manifest(self):
        self.refresh()
        path = os.path.join(self.store, fw.REMOTE_NAME)
        before = Path(path).read_text(encoding="utf-8")
        code, output, _, _ = self.run_manage("--check", catalog=False)
        self.assertEqual(code, 1)
        self.assertIn("ERROR: offline", output)
        self.assertEqual(Path(path).read_text(encoding="utf-8"), before)
        self.assertEqual(json.loads(before)["schema"], fw.REMOTE_SCHEMA)

    def test_refresh_local_writes_only_inventory_without_network(self):
        code, output, urlopen, _ = self.run_manage("--check-local")
        self.assertEqual(code, 0)
        self.assertEqual(len(fw.read_local_manifest(self.store)["installed_items"]), 2)
        self.assertFalse(os.path.exists(os.path.join(self.store, fw.REMOTE_NAME)))
        urlopen.assert_not_called()

    def test_download_updates_local_manifest_first(self):
        self.refresh()
        self.run_manage("--download", inventory=component(version="3.14"))
        installed = {i["name"]: i["version"] for i in fw.read_local_manifest(self.store)["installed_items"]}
        self.assertEqual(installed["iLO"], "3.14")
        self.assertEqual(self.packages(), [])

    def test_download_and_flash_need_a_manifest(self):
        for action in ("--download", "--flash"):
            with self.subTest(action):
                extra = ["--firmware", "ilo.fwpkg"] if action == "--flash" else []
                code, output, urlopen, flash = self.run_manage(action, *extra)
                self.assertEqual(code, 2)
                self.assertIn("remote.json not found", output)
                urlopen.assert_not_called()
                flash.assert_not_called()

    def test_download_stores_package_without_flashing(self):
        self.refresh()
        code, output, urlopen, flash = self.run_manage("--download")
        self.assertEqual(code, 0)
        self.assertEqual(self.packages(), ["ilo.fwpkg"])
        self.assertTrue(urlopen.call_args.args[0].full_url.endswith("/current/ilo.fwpkg"))
        self.assertIn("DOWNLOADED iLO", output)
        flash.assert_not_called()

    def test_download_with_firmware_selects_exact_filename(self):
        catalog = {
            "ilo.fwpkg": {
                "version": "3.14", "target": ["abc"], "deviceclass": "ilo",
            },
            "other.fwpkg": {
                "version": "2.0", "target": ["zzz"], "deviceclass": "other",
            },
        }
        self.run_manage("--check", catalog=catalog)
        code, output, urlopen, flash = self.run_manage(
            "--download", "--firmware", "other.fwpkg", catalog=catalog)
        self.assertEqual(code, 0)
        self.assertEqual(self.packages(), ["other.fwpkg"])
        self.assertTrue(urlopen.call_args.args[0].full_url.endswith("/current/other.fwpkg"))
        self.assertIn("DOWNLOADED Other", output)
        flash.assert_not_called()

    def test_download_with_multiple_firmware_preserves_argument_order(self):
        inventory = [
            {"Name": "System ROM", "Version": "1.0",
             "Oem": {"Hpe": {"Targets": ["abc"], "DeviceClass": "rom"}}},
            {"Name": "SPS Firmware", "Version": "1.0",
             "Oem": {"Hpe": {"Targets": ["zzz"], "DeviceClass": "sps"}}},
        ]
        catalog = {
            "rom.fwpkg": {
                "target": ["abc"], "version": "2.0", "deviceclass": "rom",
            },
            "sps.fwpkg": {
                "target": ["zzz"], "version": "2.0", "deviceclass": "sps",
            },
        }
        self.run_manage("--check", inventory=inventory, catalog=catalog)
        with mock.patch.object(fw, "download_package", side_effect=[True, True]) as download:
            code, output, _, flash = self.run_manage(
                "--download",
                "--firmware", "sps.fwpkg",
                "--firmware", "rom.fwpkg",
                inventory=inventory,
                catalog=catalog,
            )

        self.assertEqual(code, 0)
        self.assertEqual(
            [os.path.basename(call.args[1]) for call in download.call_args_list],
            ["sps.fwpkg", "rom.fwpkg"],
        )
        self.assertIn("DOWNLOADED SPS Firmware", output)
        self.assertIn("DOWNLOADED System ROM", output)
        flash.assert_not_called()

    def test_download_reuses_existing_package(self):
        self.refresh()
        self.run_manage("--download")
        code, output, urlopen, _ = self.run_manage("--download")
        self.assertIn("REUSED iLO", output)
        urlopen.assert_not_called()

    def test_flash_never_downloads_and_skips_missing_package(self):
        self.refresh()
        code, output, urlopen, flash = self.run_manage("--flash", "--firmware", "ilo.fwpkg")
        self.assertEqual(code, 1)
        self.assertIn("SKIPPED iLO", output)
        self.assertIn("not downloaded", output)
        urlopen.assert_not_called()
        flash.assert_not_called()

    def test_flash_flashes_downloaded_package(self):
        self.refresh()
        self.run_manage("--download")
        code, output, urlopen, flash = self.run_manage("--flash", "--firmware", "ilo.fwpkg")
        self.assertEqual(code, 0)
        self.assertEqual(os.path.basename(flash.call_args.args[1]), "ilo.fwpkg")
        self.assertIn("FLASHED iLO", output)
        self.assertIn("No server reboot is required according to package metadata.", output)
        urlopen.assert_not_called()

    def test_flash_success_reports_reboot_required_from_manifest(self):
        catalog = package(reboot_required="yes")
        self.run_manage("--check", catalog=catalog)
        self.run_manage("--download", catalog=catalog)
        code, output, _, _ = self.run_manage(
            "--flash", "--firmware", "ilo.fwpkg", catalog=catalog)
        self.assertEqual(code, 0)
        self.assertIn(
            "REBOOT REQUIRED: reboot the server to apply the staged firmware update for: iLO.",
            output,
        )

    def test_tpmover_is_passed_to_single_package_flash(self):
        self.refresh()
        self.run_manage("--download")
        code, _, _, flash = self.run_manage(
            "--flash", "--firmware", "ilo.fwpkg", "--tpmover")
        self.assertEqual(code, 0)
        flash.assert_called_once_with(
            "/usr/sbin/ilorest",
            os.path.join(self.store, "packages", "ilo.fwpkg"),
            1800,
            True,
        )

    def test_download_and_flash_combined(self):
        self.refresh()
        code, output, _, flash = self.run_manage(
            "--download", "--flash", "--firmware", "ilo.fwpkg")
        self.assertEqual(code, 0)
        flash.assert_called_once()

    def test_combined_download_failure_does_not_flash_old_package(self):
        self.refresh()
        package_dir = os.path.join(self.store, "packages")
        os.makedirs(package_dir)
        package_path = os.path.join(package_dir, "ilo.fwpkg")
        Path(package_path).write_bytes(b"old package")

        code, output, _, flash = self.run_manage(
            "--download", "--flash", "--firmware", "ilo.fwpkg",
            "--verify-checksum", payload=b"tampered")
        self.assertEqual(code, 1)
        self.assertIn("Checksum mismatch", output)
        self.assertEqual(Path(package_path).read_bytes(), b"old package")
        flash.assert_not_called()

    def test_download_and_flash_requires_firmware(self):
        with mock.patch.object(sys, "argv", ["hpe_fw_manage.py", "--download", "--flash"]), \
             contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as exc:
            manage.main()
        self.assertEqual(exc.exception.code, 2)
        self.assertIn("--download --flash requires at least one --firmware", stderr.getvalue())

    def test_firmware_requires_download_or_flash(self):
        with mock.patch.object(sys, "argv", ["hpe_fw_manage.py", "--firmware", "ilo.fwpkg"]), \
             contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as exc:
            manage.main()
        self.assertEqual(exc.exception.code, 2)
        self.assertIn("--firmware requires --download or --flash", stderr.getvalue())

    def test_flash_with_unlisted_firmware_does_not_flash(self):
        self.refresh()
        code, output, urlopen, flash = self.run_manage(
            "--flash", "--firmware", "ilo5_323.fwpkg")
        self.assertEqual(code, 2)
        self.assertIn("not eligible pending firmware packages", output)
        urlopen.assert_not_called()
        flash.assert_not_called()

    def test_flash_without_firmware_lists_candidates_only(self):
        self.refresh()
        code, output, urlopen, flash = self.run_manage("--flash")
        self.assertEqual(code, 0)
        self.assertIn("FLASH CANDIDATE iLO: 3.13 -> 3.14 [recommended] (ilo.fwpkg)", output)
        self.assertIn("Preview only; nothing was flashed", output)
        urlopen.assert_not_called()
        flash.assert_not_called()

    def test_flash_with_firmware_selects_exact_filename(self):
        catalog = {
            "ilo.fwpkg": {
                "version": "3.14", "target": ["abc"], "deviceclass": "ilo",
            },
            "other.fwpkg": {
                "version": "2.0", "target": ["zzz"], "deviceclass": "other",
            },
        }
        self.run_manage("--check", catalog=catalog)

        self.run_manage("--download", catalog=catalog)
        self.assertCountEqual(self.packages(), ["ilo.fwpkg", "other.fwpkg"])
        code, output, _, flash = self.run_manage(
            "--flash", "--firmware", "other.fwpkg", catalog=catalog)
        self.assertEqual(code, 0)
        self.assertEqual(os.path.basename(flash.call_args.args[1]), "other.fwpkg")
        self.assertIn("FLASHED Other", output)

    def test_multiple_firmware_uploads_and_queues_in_requested_order(self):
        inventory = [
            {"Name": "System ROM", "Version": "1.0",
             "Oem": {"Hpe": {"Targets": ["abc"], "DeviceClass": "rom"}}},
            {"Name": "SPS Firmware", "Version": "1.0",
             "Oem": {"Hpe": {"Targets": ["zzz"], "DeviceClass": "sps"}}},
        ]
        catalog = {
            "rom.fwpkg": {
                "target": ["abc"], "version": "2.0", "deviceclass": "rom",
                "reboot_required": "yes",
            },
            "sps.fwpkg": {
                "target": ["zzz"], "version": "2.0", "deviceclass": "sps",
                "reboot_required": "yes",
            },
        }
        self.run_manage("--check", inventory=inventory, catalog=catalog)
        package_dir = os.path.join(self.store, "packages")
        os.makedirs(package_dir)
        for filename in catalog:
            Path(package_dir, filename).write_bytes(PAYLOAD)

        pending_queue = ilorest_json({})
        empty_repository = ilorest_json({})
        rom_repository = ilorest_json({
            "rom-id": repository_record("rom.fwpkg", "2.0", "rom", ["abc"]),
        })
        full_repository = ilorest_json({
            "rom-id": repository_record("rom.fwpkg", "2.0", "rom", ["abc"]),
            "sps-id": repository_record("sps.fwpkg", "2.0", "sps", ["zzz"]),
        })
        verified_queue = ilorest_json({
            "Update-1": {"Filename": "rom.fwpkg", "State": "Pending"},
            "Update-2": {"Filename": "sps.fwpkg", "State": "Pending"},
        })
        responses = [
            (0, pending_queue),
            (0, empty_repository),
            (0, "rom uploaded"),
            (0, rom_repository),
            (0, "rom queued"),
            (0, "sps uploaded"),
            (0, full_repository),
            (0, "sps queued"),
            (0, verified_queue),
        ]
        with mock.patch.object(manage, "run_ilorest", side_effect=responses) as ilorest:
            code, output, _, flash = self.run_manage(
                "--flash",
                "--firmware", "rom.fwpkg",
                "--firmware", "sps.fwpkg",
                "--tpmover",
                inventory=inventory,
                catalog=catalog,
            )

        self.assertEqual(code, 0)
        self.assertEqual(
            [call.args[1] for call in ilorest.call_args_list],
            [
                ["--nocache", "taskqueue", "--json"],
                ["--nocache", "listcomp", "--json"],
                ["--nocache", "uploadcomp", "--forceupload", "--component", os.path.join(package_dir, "rom.fwpkg")],
                ["--nocache", "listcomp", "--json"],
                ["--nocache", "taskqueue", "create", "rom.fwpkg", "--tpmover"],
                ["--nocache", "uploadcomp", "--forceupload", "--component", os.path.join(package_dir, "sps.fwpkg")],
                ["--nocache", "listcomp", "--json"],
                ["--nocache", "taskqueue", "create", "sps.fwpkg", "--tpmover"],
                ["--nocache", "taskqueue", "--json"],
            ],
        )
        self.assertIn("VERIFIED rom.fwpkg [Pending]", output)
        self.assertIn("VERIFIED sps.fwpkg [Pending]", output)
        self.assertIn(
            "REBOOT REQUIRED: reboot the server to apply the queued firmware updates for: "
            "System ROM, SPS Firmware.",
            output,
        )
        flash.assert_not_called()

    def test_multiple_firmware_upload_failure_does_not_queue_updates(self):
        inventory = [
            {"Name": "System ROM", "Version": "1.0",
             "Oem": {"Hpe": {"Targets": ["abc"], "DeviceClass": "rom"}}},
            {"Name": "SPS Firmware", "Version": "1.0",
             "Oem": {"Hpe": {"Targets": ["zzz"], "DeviceClass": "sps"}}},
        ]
        catalog = {
            "rom.fwpkg": {
                "target": ["abc"], "version": "2.0", "deviceclass": "rom",
            },
            "sps.fwpkg": {
                "target": ["zzz"], "version": "2.0", "deviceclass": "sps",
            },
        }
        self.run_manage("--check", inventory=inventory, catalog=catalog)
        package_dir = os.path.join(self.store, "packages")
        os.makedirs(package_dir)
        for filename in catalog:
            Path(package_dir, filename).write_bytes(PAYLOAD)

        with mock.patch.object(
            manage,
            "run_ilorest",
            side_effect=[
                (0, ilorest_json({})),
                (0, ilorest_json({})),
                (1, "upload failed"),
            ],
        ) as ilorest:
            code, output, _, _ = self.run_manage(
                "--flash",
                "--firmware", "rom.fwpkg",
                "--firmware", "sps.fwpkg",
                inventory=inventory,
                catalog=catalog,
            )

        self.assertEqual(code, 1)
        self.assertIn("FAILED upload rom.fwpkg", output)
        self.assertEqual(ilorest.call_count, 3)

    def test_multiple_firmware_upload_not_visible_prevents_queue(self):
        inventory = [
            {"Name": "System ROM", "Version": "1.0",
             "Oem": {"Hpe": {"Targets": ["abc"], "DeviceClass": "rom"}}},
            {"Name": "SPS Firmware", "Version": "1.0",
             "Oem": {"Hpe": {"Targets": ["zzz"], "DeviceClass": "sps"}}},
        ]
        catalog = {
            "rom.fwpkg": {
                "target": ["abc"], "version": "2.0", "deviceclass": "rom",
            },
            "sps.fwpkg": {
                "target": ["zzz"], "version": "2.0", "deviceclass": "sps",
            },
        }
        self.run_manage("--check", inventory=inventory, catalog=catalog)
        package_dir = os.path.join(self.store, "packages")
        os.makedirs(package_dir)
        for filename in catalog:
            Path(package_dir, filename).write_bytes(PAYLOAD)

        with mock.patch.object(
            manage,
            "run_ilorest",
            side_effect=[
                (0, ilorest_json({})),
                (0, ilorest_json({})),
                (0, "rom uploaded"),
                (0, ilorest_json({})),
            ],
        ) as ilorest:
            code, output, _, _ = self.run_manage(
                "--flash",
                "--firmware", "rom.fwpkg",
                "--firmware", "sps.fwpkg",
                inventory=inventory,
                catalog=catalog,
            )

        self.assertEqual(code, 1)
        self.assertIn("rom.fwpkg", output)
        self.assertIn("not represented in the iLO repository", output)
        self.assertIn("No task was queued for this package", output)
        self.assertEqual(ilorest.call_count, 4)

    def test_multiple_firmware_retry_skips_queued_package_and_reuses_uploaded_package(self):
        inventory = [
            {"Name": "System ROM", "Version": "2.0",
             "Oem": {"Hpe": {"Targets": ["abc"], "DeviceClass": "rom"}}},
            {"Name": "SPS Firmware", "Version": "1.0",
             "Oem": {"Hpe": {"Targets": ["zzz"], "DeviceClass": "sps"}}},
        ]
        catalog = {
            "rom.fwpkg": {
                "target": ["abc"], "version": "2.0", "deviceclass": "rom",
            },
            "sps.fwpkg": {
                "target": ["zzz"], "version": "2.0", "deviceclass": "sps",
            },
        }
        self.run_manage("--check", inventory=inventory, catalog=catalog)

        rom_complete = ilorest_json({
            "Update-1": {"Filename": "rom.fwpkg", "State": "Complete"},
        })
        both_queued = ilorest_json({
            "Update-1": {"Filename": "rom.fwpkg", "State": "Complete"},
            "Update-2": {"Filename": "sps.zip", "State": "Pending"},
        })
        repository = ilorest_json({
            "rom-id": repository_record("rom.fwpkg", "2.0", "rom", ["abc"]),
            "sps-id": repository_record("sps.zip", "2.0", "sps", ["zzz"]),
        })
        with mock.patch.object(
            manage,
            "run_ilorest",
            side_effect=[
                (0, rom_complete),
                (0, repository),
                (0, "SPS queued"),
                (0, both_queued),
            ],
        ) as ilorest:
            code, output, _, _ = self.run_manage(
                "--flash",
                "--firmware", "rom.fwpkg",
                "--firmware", "sps.fwpkg",
                inventory=inventory,
                catalog=catalog,
            )

        self.assertEqual(code, 0)
        self.assertIn("ALREADY IN TASK QUEUE rom.fwpkg [Complete]", output)
        self.assertIn("REUSING sps.zip already present in iLO repository", output)
        self.assertIn("QUEUEING SPS Firmware", output)
        self.assertEqual(
            [call.args[1] for call in ilorest.call_args_list],
            [
                ["--nocache", "taskqueue", "--json"],
                ["--nocache", "listcomp", "--json"],
                ["--nocache", "taskqueue", "create", "sps.zip"],
                ["--nocache", "taskqueue", "--json"],
            ],
        )

        with mock.patch.object(
            manage,
            "run_ilorest",
            side_effect=[
                (0, both_queued),
                (0, repository),
                (0, both_queued),
            ],
        ) as ilorest:
            code, retry_output, _, _ = self.run_manage(
                "--flash",
                "--firmware", "rom.fwpkg",
                "--firmware", "sps.fwpkg",
                inventory=inventory,
                catalog=catalog,
            )

        self.assertEqual(code, 0)
        self.assertIn("ALREADY IN TASK QUEUE rom.fwpkg [Complete]", retry_output)
        self.assertIn("ALREADY IN TASK QUEUE sps.fwpkg [Pending]", retry_output)
        self.assertEqual(
            [call.args[1] for call in ilorest.call_args_list],
            [
                ["--nocache", "taskqueue", "--json"],
                ["--nocache", "listcomp", "--json"],
                ["--nocache", "taskqueue", "--json"],
            ],
        )

    def test_nonpending_multi_firmware_requires_existing_queue_task(self):
        inventory = [
            {"Name": "System ROM", "Version": "2.0",
             "Oem": {"Hpe": {"Targets": ["abc"], "DeviceClass": "rom"}}},
            {"Name": "SPS Firmware", "Version": "1.0",
             "Oem": {"Hpe": {"Targets": ["zzz"], "DeviceClass": "sps"}}},
        ]
        catalog = {
            "rom.fwpkg": {
                "target": ["abc"], "version": "2.0", "deviceclass": "rom",
            },
            "sps.fwpkg": {
                "target": ["zzz"], "version": "2.0", "deviceclass": "sps",
            },
        }
        self.run_manage("--check", inventory=inventory, catalog=catalog)
        repository = ilorest_json({
            "sps-id": repository_record("sps.zip", "2.0", "sps", ["zzz"]),
        })

        with mock.patch.object(
            manage,
            "run_ilorest",
            side_effect=[
                (0, ilorest_json({})),
                (0, repository),
            ],
        ) as ilorest:
            code, output, _, _ = self.run_manage(
                "--flash",
                "--firmware", "rom.fwpkg",
                "--firmware", "sps.fwpkg",
                inventory=inventory,
                catalog=catalog,
            )

        self.assertEqual(code, 1)
        self.assertIn("refusing to requeue them: rom.fwpkg", output)
        self.assertNotIn("UPLOADING", output)
        self.assertNotIn("QUEUEING", output)
        self.assertEqual(ilorest.call_count, 2)

    def test_multiple_firmware_queue_failure_stops_later_tasks(self):
        inventory = [
            {"Name": "System ROM", "Version": "1.0",
             "Oem": {"Hpe": {"Targets": ["abc"], "DeviceClass": "rom"}}},
            {"Name": "SPS Firmware", "Version": "1.0",
             "Oem": {"Hpe": {"Targets": ["zzz"], "DeviceClass": "sps"}}},
        ]
        catalog = {
            "rom.fwpkg": {
                "target": ["abc"], "version": "2.0", "deviceclass": "rom",
            },
            "sps.fwpkg": {
                "target": ["zzz"], "version": "2.0", "deviceclass": "sps",
            },
        }
        self.run_manage("--check", inventory=inventory, catalog=catalog)
        package_dir = os.path.join(self.store, "packages")
        os.makedirs(package_dir)
        for filename in catalog:
            Path(package_dir, filename).write_bytes(PAYLOAD)

        with mock.patch.object(
            manage,
            "run_ilorest",
            side_effect=[
                (0, ilorest_json({})),
                (0, ilorest_json({})),
                (0, "rom uploaded"),
                (0, ilorest_json({
                    "rom-id": repository_record("rom.fwpkg", "2.0", "rom", ["abc"]),
                })),
                (1, "queue rejected"),
            ],
        ) as ilorest:
            code, output, _, _ = self.run_manage(
                "--flash",
                "--firmware", "rom.fwpkg",
                "--firmware", "sps.fwpkg",
                inventory=inventory,
                catalog=catalog,
            )

        self.assertEqual(code, 1)
        self.assertIn("FAILED queueing rom.fwpkg", output)
        self.assertIn("Previously queued tasks remain in place", output)
        self.assertEqual(ilorest.call_count, 5)

    def test_bridge_updates_progress_one_eligible_version_per_inventory_refresh(self):
        catalog = {
            "ilo-2.fwpkg": {
                "version": "2.0", "target": ["abc"], "deviceclass": "ilo",
                "minimum_active_version": "1.0",
            },
            "ilo-3.fwpkg": {
                "version": "3.0", "target": ["abc"], "deviceclass": "ilo",
                "minimum_active_version": "2.0",
            },
            "ilo-4.fwpkg": {
                "version": "4.0", "target": ["abc"], "deviceclass": "ilo",
                "minimum_active_version": "3.0",
            },
        }

        code, output, _, _ = self.run_manage("--check", inventory=component(version="1.0"), catalog=catalog)
        self.assertEqual(code, 0)
        self.assertIn(
            "CHECKED iLO: 1.0 -> 2.0 (bridge to 4.0; requires active 3.0) "
            "(ilo-2.fwpkg) [recommended]",
            output,
        )
        code, output, _, flash = self.run_manage(
            "--download", "--flash", "--firmware", "ilo-2.fwpkg",
            inventory=component(version="1.0"), catalog=catalog)
        self.assertEqual(code, 0)
        self.assertIn("DOWNLOADED iLO: 1.0 -> 2.0 (bridge to 4.0; requires active 3.0)", output)
        self.assertIn("FLASHED iLO: 1.0 -> 2.0 (bridge to 4.0; requires active 3.0)", output)
        self.assertEqual(os.path.basename(flash.call_args.args[1]), "ilo-2.fwpkg")
        self.assertEqual(self.packages(), ["ilo-2.fwpkg"])

        code, output, _, _ = self.run_manage("--check", inventory=component(version="2.0"), catalog=catalog)
        self.assertEqual(code, 0)
        self.assertIn("CHECKED iLO: 2.0 -> 3.0 (bridge to 4.0; requires active 3.0) "
                      "(ilo-3.fwpkg) [recommended]", output)
        code, output, _, _ = self.run_manage("--check", inventory=component(version="3.0"), catalog=catalog)
        self.assertEqual(code, 0)
        self.assertIn("CHECKED iLO: 3.0 -> 4.0 (ilo-4.fwpkg) [recommended]", output)
        self.assertNotIn("bridge to", output)

    def test_unmet_minimum_without_bridge_is_unresolved(self):
        catalog = package(minimum_active_version="3.20")
        code, output, _, _ = self.run_manage("--check", catalog=catalog)
        self.assertEqual(code, 0)
        self.assertIn(
            "CHECKED iLO: available updates require active version 3.20; "
            "no eligible bridge package found [unresolved]",
            output,
        )
        code, output, urlopen, flash = self.run_manage("--download", catalog=catalog)
        self.assertEqual(code, 0)
        self.assertNotIn("DOWNLOADED", output)
        urlopen.assert_not_called()
        flash.assert_not_called()

    def test_dry_run_option_is_removed(self):
        with mock.patch.object(sys, "argv", ["hpe_fw_manage.py", "--download", "--dry-run"]), \
             contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as exc:
            manage.main()
        self.assertEqual(exc.exception.code, 2)
        self.assertIn("unrecognized arguments: --dry-run", stderr.getvalue())

    def test_flash_failure_returns_error(self):
        self.refresh()
        self.run_manage("--download")
        code, output, _, _ = self.run_manage(
            "--flash", "--firmware", "ilo.fwpkg", flash_result=(1, "bad"))
        self.assertEqual(code, 1)
        self.assertIn("FAILED iLO: ilorest exit 1: bad", output)

    def test_verify_checksum_mismatch_leaves_no_file(self):
        self.refresh()
        code, output, _, _ = self.run_manage("--download", "--verify-checksum", payload=b"tampered")
        self.assertEqual(code, 1)
        self.assertIn("Checksum mismatch", output)
        self.assertEqual(self.packages(), [])

    def test_verify_checksum_skips_package_without_checksum(self):
        self.refresh()
        code, output, urlopen, _ = self.run_manage("--download", "--verify-checksum", side=sidecar(sha=""))
        self.assertEqual(code, 0)
        self.assertIn("SKIPPED iLO", output)
        urlopen.assert_not_called()

    def test_default_download_does_not_need_checksum(self):
        self.refresh()
        code, _, _, _ = self.run_manage("--download", side=sidecar(sha=""))
        self.assertEqual(code, 0)
        self.assertEqual(self.packages(), ["ilo.fwpkg"])

    def test_skips_unsafe_updates(self):
        cases = {
            "rpm package": (package("ilo.rpm"), []),
            "severity": (package(), ["--min-severity", "critical"]),
        }
        for label, (catalog, extra) in cases.items():
            with self.subTest(label):
                self.run_manage("--check", catalog=catalog)
                code, output, urlopen, flash = self.run_manage("--download", *extra, catalog=catalog)
                self.assertEqual(code, 0)
                self.assertIn("SKIPPED iLO", output)
                urlopen.assert_not_called()
                flash.assert_not_called()

    def test_null_minimum_version_does_not_block(self):
        self.run_manage("--check", catalog=package(minimum_active_version="null"))
        _, output, _, _ = self.run_manage("--download")
        self.assertIn("DOWNLOADED", output)

    def test_unresolved_components_are_never_flashed(self):
        inventory = [{"Name": "NIC", "Version": "1", "Oem": {"Hpe": {"Targets": ["abc"]}}}]
        self.refresh()
        code, output, _, flash = self.run_manage("--flash", inventory=inventory)
        self.assertEqual(code, 0)
        self.assertIn("SKIPPED NIC: matching targets lack device-class information [unresolved]", output)
        flash.assert_not_called()


if __name__ == "__main__":
    unittest.main()
