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
        self.assertIn("CHECKED iLO: 3.13 -> 3.14 [recommended]", output)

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
                extra = ["--only", "^iLO$"] if action == "--flash" else []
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

    def test_download_reuses_existing_package(self):
        self.refresh()
        self.run_manage("--download")
        code, output, urlopen, _ = self.run_manage("--download")
        self.assertIn("REUSED iLO", output)
        urlopen.assert_not_called()

    def test_flash_never_downloads_and_skips_missing_package(self):
        self.refresh()
        code, output, urlopen, flash = self.run_manage("--flash", "--only", "^iLO$")
        self.assertEqual(code, 0)
        self.assertIn("SKIPPED iLO", output)
        self.assertIn("not downloaded", output)
        urlopen.assert_not_called()
        flash.assert_not_called()

    def test_flash_flashes_downloaded_package(self):
        self.refresh()
        self.run_manage("--download")
        code, output, urlopen, flash = self.run_manage("--flash", "--only", "^iLO$")
        self.assertEqual(code, 0)
        self.assertEqual(os.path.basename(flash.call_args.args[1]), "ilo.fwpkg")
        self.assertIn("FLASHED iLO", output)
        urlopen.assert_not_called()

    def test_download_and_flash_combined(self):
        self.refresh()
        code, output, _, flash = self.run_manage("--download", "--flash", "--only", "^iLO$")
        self.assertEqual(code, 0)
        flash.assert_called_once()

    def test_flash_requires_exactly_one_pending_component(self):
        catalog = {
            "ilo.fwpkg": {
                "version": "3.14", "target": ["abc"], "deviceclass": "ilo",
            },
            "other.fwpkg": {
                "version": "2.0", "target": ["zzz"], "deviceclass": "other",
            },
        }
        self.run_manage("--check", catalog=catalog)

        code, output, _, flash = self.run_manage("--flash", "--only", ".*", catalog=catalog)
        self.assertEqual(code, 2)
        self.assertIn("--only must match exactly one pending component; matched 2", output)
        flash.assert_not_called()

    def test_flash_requires_only(self):
        with mock.patch.object(sys, "argv", ["hpe_fw_manage.py", "--flash"]), \
             contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as exc:
            manage.main()
        self.assertEqual(exc.exception.code, 2)
        self.assertIn("--flash requires --only", stderr.getvalue())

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
        self.assertIn("CHECKED iLO: 1.0 -> 2.0 (bridge to 4.0; requires active 3.0)", output)
        code, output, _, flash = self.run_manage(
            "--download", "--flash", "--only", "^iLO$",
            inventory=component(version="1.0"), catalog=catalog)
        self.assertEqual(code, 0)
        self.assertIn("DOWNLOADED iLO: 1.0 -> 2.0 (bridge to 4.0; requires active 3.0)", output)
        self.assertIn("FLASHED iLO: 1.0 -> 2.0 (bridge to 4.0; requires active 3.0)", output)
        self.assertEqual(os.path.basename(flash.call_args.args[1]), "ilo-2.fwpkg")
        self.assertEqual(self.packages(), ["ilo-2.fwpkg"])

        code, output, _, _ = self.run_manage("--check", inventory=component(version="2.0"), catalog=catalog)
        self.assertEqual(code, 0)
        self.assertIn("CHECKED iLO: 2.0 -> 3.0 (bridge to 4.0; requires active 3.0)", output)
        code, output, _, _ = self.run_manage("--check", inventory=component(version="3.0"), catalog=catalog)
        self.assertEqual(code, 0)
        self.assertIn("CHECKED iLO: 3.0 -> 4.0 [recommended]", output)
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

    def test_dry_run_neither_downloads_nor_flashes(self):
        self.refresh()
        code, output, urlopen, flash = self.run_manage(
            "--download", "--flash", "--dry-run", "--only", "^iLO$")
        self.assertEqual(code, 0)
        self.assertIn("WOULD DOWNLOAD iLO", output)
        urlopen.assert_not_called()
        flash.assert_not_called()
        self.assertEqual(self.packages(), [])

    def test_flash_failure_returns_error(self):
        self.refresh()
        self.run_manage("--download")
        code, output, _, _ = self.run_manage("--flash", "--only", "^iLO$", flash_result=(1, "bad"))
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
            "not selected": (package(), ["--only", "^Other$"]),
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
        _, output, _, _ = self.run_manage("--download", "--dry-run")
        self.assertIn("WOULD DOWNLOAD", output)

    def test_unresolved_components_are_never_flashed(self):
        inventory = [{"Name": "NIC", "Version": "1", "Oem": {"Hpe": {"Targets": ["abc"]}}}]
        self.refresh()
        code, output, _, flash = self.run_manage("--flash", "--only", "^NIC$", inventory=inventory)
        self.assertEqual(code, 2)
        self.assertIn("SKIPPED NIC: matching targets lack device-class information [unresolved]", output)
        flash.assert_not_called()


if __name__ == "__main__":
    unittest.main()
