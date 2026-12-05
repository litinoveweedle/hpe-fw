import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

import check_hpe_fw as plugin
import hpe_fw as fw


def inventory_item(name="iLO", version="3.13", targets=("abc",), deviceclass="ilo"):
    hpe = {"Targets": list(targets)}
    if deviceclass:
        hpe["DeviceClass"] = deviceclass
    return {"Name": name, "Version": version, "Oem": {"Hpe": hpe}}


def write_manifest(store, catalog, severities=None, age=0, inventory=(), local_age=0, local=True):
    packages = fw.extract_repo_packages(catalog)
    fw.atomic_write_json(os.path.join(store, fw.REMOTE_NAME), {
        "schema": fw.REMOTE_SCHEMA,
        "refreshed_at": time.time() - age,
        "model": "ProLiant Test Gen10",
        "slug": "fwpp-gen10",
        "packages": [fw.package_to_record(p) for p in packages],
        "severities": severities or {},
    })
    if local:
        fw.atomic_write_json(os.path.join(store, fw.LOCAL_NAME), {
            "schema": fw.LOCAL_SCHEMA,
            "refreshed_at": time.time() - local_age,
            "installed": [fw.installed_to_record(i) for i in fw.extract_installed_items(list(inventory))],
        })


class PluginTests(unittest.TestCase):
    def run_check(self, inventory, catalog, extra_args=(), severities=None, age=0, manifest=True, local_age=0, local=True):
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as store:
            if manifest:
                write_manifest(store, catalog, severities, age, inventory, local_age, local)
            args = ["check_hpe_fw.py", "--store-dir", store, *extra_args]
            with mock.patch.object(sys, "argv", args), \
                 mock.patch.object(fw, "get_local_inventory", side_effect=AssertionError("iLO used")), \
                 mock.patch.object(fw.urllib.request, "urlopen", side_effect=AssertionError("network used")), \
                 contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as exc:
                plugin.main()
        return exc.exception.code, output.getvalue()

    def test_reports_manifest_severity_without_ilorest(self):
        catalog = {"ilo.fwpkg": {"version": "3.14", "target": ["abc"], "deviceclass": "ilo"}}
        with mock.patch.dict(os.environ, {"PATH": ""}):
            code, output = self.run_check([inventory_item(targets=("ABC",))], catalog, severities={"ilo.fwpkg": "critical"})
        self.assertEqual(code, plugin.STATE_CRITICAL)
        self.assertIn("1 Critical", output)
        self.assertIn("iLO: 3.13 -> 3.14", output)

    def test_reports_eligible_bridge_update(self):
        catalog = {
            "ilo-2.fwpkg": {
                "version": "2.0", "target": ["abc"], "deviceclass": "ilo",
                "minimum_active_version": "1.0",
            },
            "ilo-4.fwpkg": {
                "version": "4.0", "target": ["abc"], "deviceclass": "ilo",
                "minimum_active_version": "3.0",
            },
        }
        code, output = self.run_check(
            [inventory_item(version="1.0")], catalog, severities={"ilo-2.fwpkg": "recommended"})
        self.assertEqual(code, plugin.STATE_WARNING)
        self.assertIn("iLO: 1.0 -> 2.0 (bridge to 4.0; requires active 3.0)", output)

    def test_missing_manifest_is_unknown_without_network(self):
        code, output = self.run_check([inventory_item()], {}, manifest=False)
        self.assertEqual(code, plugin.STATE_UNKNOWN)
        self.assertIn("hpe_fw_manage.py --check", output)

    def test_missing_local_manifest_is_unknown(self):
        code, output = self.run_check([inventory_item()], {}, local=False)
        self.assertEqual(code, plugin.STATE_UNKNOWN)
        self.assertIn("hpe_fw_manage.py --check-local", output)

    def test_unusable_manifest_is_unknown(self):
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as store:
            Path(store, fw.REMOTE_NAME).write_text("{broken", encoding="utf-8")
            with mock.patch.object(sys, "argv", ["check_hpe_fw.py", "--store-dir", store]), \
                 contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as exc:
                plugin.main()
        self.assertEqual(exc.exception.code, plugin.STATE_UNKNOWN)
        self.assertIn("Cannot read", output.getvalue())

    def test_stale_manifest_warns_and_is_visible(self):
        catalog = {"ilo.fwpkg": {"target": ["abc"], "version": "3.13", "deviceclass": "ilo"}}
        code, output = self.run_check([inventory_item()], catalog, age=3 * 86400)
        self.assertEqual(code, plugin.STATE_WARNING)
        self.assertIn("STALE: remote.json refreshed 72h ago", output)
        code, _ = self.run_check([inventory_item()], catalog, ["--max-age", "999999"], age=3 * 86400)
        self.assertEqual(code, plugin.STATE_OK)

    def test_stale_local_manifest_warns(self):
        catalog = {"ilo.fwpkg": {"target": ["abc"], "version": "3.13", "deviceclass": "ilo"}}
        code, output = self.run_check([inventory_item()], catalog, local_age=3 * 86400)
        self.assertEqual(code, plugin.STATE_WARNING)
        self.assertIn("STALE: local.json refreshed 72h ago", output)

    def test_unknown_severity_is_warning(self):
        catalog = {"ilo.fwpkg": {"target": ["abc"], "version": "3.14", "deviceclass": "ilo"}}
        for severities in ({}, {"ilo.fwpkg": "bogus"}):
            with self.subTest(severities):
                code, output = self.run_check([inventory_item(version="3.13 Apr 24 2025")], catalog, severities=severities)
                self.assertEqual(code, plugin.STATE_WARNING)
                self.assertIn("[NO SEVERITY] iLO:", output)
                self.assertIn("severity not available", output)
                self.assertNotIn("404", output)

    def test_release_date_does_not_make_installed_version_newer(self):
        catalog = {"ilo.fwpkg": {"target": ["abc"], "version": "3.13.1", "deviceclass": "ilo"}}
        code, output = self.run_check(
            [inventory_item(version="3.13 Apr 24 2025")], catalog, severities={"ilo.fwpkg": "recommended"})
        self.assertEqual(code, plugin.STATE_WARNING)
        self.assertIn("3.13 Apr 24 2025 -> 3.13.1", output)

    def test_unparseable_matching_version_is_unresolved(self):
        catalog = {"c.fwpkg": {"target": ["abc"], "version": "1.0", "deviceclass": "controller"}}
        code, output = self.run_check([inventory_item("Controller", "0x0B", deviceclass="controller")], catalog)
        self.assertEqual(code, plugin.STATE_UNKNOWN)
        self.assertIn("unsupported version format", output)

    def test_shared_target_requires_matching_device_class(self):
        catalog = {"rom.fwpkg": {"target": ["shared"], "version": "4.0", "deviceclass": "rom"}}
        code, output = self.run_check([inventory_item("Other", "1.0", ("shared",), "other")], catalog)
        self.assertEqual(code, plugin.STATE_UNKNOWN)
        self.assertIn("0/1 components matched", output)
        self.assertNotIn("Other: 1.0 -> 4.0", output)

    def test_missing_class_is_unresolved_and_can_be_ignored(self):
        inventory = [inventory_item("Ambiguous", "1", ("abc",), None), inventory_item("Known", "1", ("def",), "known")]
        catalog = {
            "a.fwpkg": {"target": ["abc"], "version": "2", "deviceclass": "abc"},
            "b.fwpkg": {"target": ["def"], "version": "1", "deviceclass": "known"},
        }
        code, output = self.run_check(inventory, catalog)
        self.assertEqual(code, plugin.STATE_UNKNOWN)
        self.assertIn("UNRESOLVED: Ambiguous", output)
        code, output = self.run_check(inventory, catalog, ["--ignore", "^Ambiguous$"])
        self.assertEqual(code, plugin.STATE_OK)
        self.assertIn("1/1 components matched", output)

    def test_manifest_without_matching_packages_is_unknown(self):
        code, output = self.run_check([inventory_item()], {})
        self.assertEqual(code, plugin.STATE_UNKNOWN)
        self.assertIn("0/1 components matched", output)

    def test_invalid_regex_is_unknown(self):
        output = io.StringIO()
        with mock.patch.object(sys, "argv", ["check_hpe_fw.py", "--ignore", "["]), \
             contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as exc:
            plugin.main()
        self.assertEqual(exc.exception.code, plugin.STATE_UNKNOWN)
        self.assertIn("invalid --ignore regex", output.getvalue())


if __name__ == "__main__":
    unittest.main()
