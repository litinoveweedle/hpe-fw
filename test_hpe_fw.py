import io
import json
import os
import tempfile
import time
import unittest
import zipfile
from unittest import mock

import hpe_fw as fw

REPO_URL = "https://example.test/repo/current/fwrepodata/fwrepo.json"


def make_fwpkg(version="3.14", type_of_change="1", name="ilo.fwpkg"):
    xml = (
        '<cpq_package><filename>%s</filename><version value="%s" revision="" type_of_change="%s"/>'
        '<revision_history><revision><version value="1.0" revision="" type_of_change="2"/>'
        "</revision></revision_history></cpq_package>" % (name, version, type_of_change)
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("big.bin", os.urandom(600 * 1024))
        archive.writestr(name[:-6] + ".xml", xml)
        archive.writestr("payload.json", "{}")
    return buffer.getvalue()


def package(filename="ilo.fwpkg", version="3.14"):
    return {"filename": filename, "version": version, "parsed_version": fw.parse_version(version),
            "criticality": "", "targets": {"abc"}}


class FakeServer:
    """urlopen replacement serving one blob with Range support."""

    def __init__(self, blob, ranges=True):
        self.blob, self.ranges, self.requests = blob, ranges, []

    def __call__(self, request, timeout=None):
        header = request.get_header("Range")
        self.requests.append(header)
        total = len(self.blob)
        if not self.ranges or not header:
            data, status, content_range = self.blob, 200, ""
        else:
            spec = header.split("=")[1]
            if spec.startswith("-"):
                start, end = max(0, total - int(spec[1:])), total - 1
            else:
                first, last = spec.split("-")
                start, end = int(first), min(int(last), total - 1)
            data, status = self.blob[start:end + 1], 206
            content_range = f"bytes {start}-{end}/{total}"
        response = mock.MagicMock()
        response.status = status
        response.headers = {"Content-Range": content_range}
        response.read.return_value = data
        response.__enter__.return_value = response
        return response


class InventoryTests(unittest.TestCase):
    def test_extracts_ilorest_targets_and_retains_unparseable_version(self):
        data = [
            {
                "Name": "System ROM",
                "Version": "U44 v3.60 (05/16/2025)",
                "Oem": {"Hpe": {"Targets": [" ABC-123 ", "DEF-456"]}},
            },
            {"Name": "No targets", "Version": "1.0", "Oem": {"Hpe": {}}},
            {"Name": "Missing version", "Version": "", "Oem": {"Hpe": {"Targets": ["abc"]}}},
            {"Name": "Unavailable version", "Version": "N/A", "Oem": {"Hpe": {"Targets": ["abc"]}}},
            {"Name": "Malformed OEM", "Version": "1.0", "Oem": None},
            {"Name": "Empty target", "Version": "1.0", "Oem": {"Hpe": {"Targets": [" "]}}},
        ]

        items = fw.extract_installed_items(data)

        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["name"], "System ROM")
        self.assertEqual(items[0]["parsed_version"], (3, 60))
        self.assertEqual(items[0]["targets"], {"abc-123", "def-456"})
        self.assertIsNone(items[1]["parsed_version"])

    def test_inventory_uses_resolved_ilorest(self):
        with mock.patch.object(fw, "run_command_json", return_value=[]) as run:
            self.assertEqual(fw.get_local_inventory("/usr/sbin/ilorest", timeout=12), [])
        run.assert_called_once_with(
            ["/usr/sbin/ilorest", "--nocache", "get", "--select", "SoftwareInventory.", "--json"],
            timeout=12,
        )

    def test_inventory_execution_failure_raises(self):
        with mock.patch.object(fw.subprocess, "run", side_effect=PermissionError("permission denied")):
            with self.assertRaisesRegex(RuntimeError, "Cannot execute '/usr/sbin/ilorest'"):
                fw.get_local_inventory("/usr/sbin/ilorest")

    def test_model_detection_uses_resolved_ilorest(self):
        with mock.patch.object(fw, "run_command_json", return_value={"Model": "ProLiant DL380 Gen10"}) as run:
            result = fw.detect_generation_slug("/usr/sbin/ilorest")
        self.assertEqual(result, ("ProLiant DL380 Gen10", "fwpp-gen10"))
        run.assert_called_once_with(
            ["/usr/sbin/ilorest", "--nocache", "get", "Model", "--select", "ComputerSystem.", "--json"],
            timeout=30,
        )

    def test_version_formats(self):
        self.assertEqual(fw.parse_version("3.13 Apr 24 2025"), (3, 13))
        self.assertEqual(fw.parse_version("U44 v3.76 (05/28/2026)"), (3, 76))
        self.assertEqual(fw.parse_version("3.76_05-28-2026"), (3, 76))
        self.assertEqual(fw.parse_version("3.13.0"), (3, 13))
        self.assertIsNone(fw.parse_version("0x0B"))
        self.assertIsNone(fw.parse_version("8B2QJXD7"))


class CacheTests(unittest.TestCase):
    def test_cache_is_url_specific_and_stale_fallback_is_visible(self):
        notes = []
        with tempfile.TemporaryDirectory() as directory:
            response1 = mock.MagicMock()
            response1.__enter__.return_value.read.return_value = b'{"value": 1}'
            response2 = mock.MagicMock()
            response2.__enter__.return_value.read.return_value = b'{"value": 2}'
            with mock.patch.object(fw.urllib.request, "urlopen", side_effect=[response1, response2, OSError("offline")]):
                first = fw.fetch_json("https://example.test/a", directory, 60, 5, notes)
                second = fw.fetch_json("https://example.test/b", directory, 60, 5, notes)
                stale = fw.fetch_json("https://example.test/a", directory, 0, 5, notes)
            self.assertEqual((first, second, stale), ({"value": 1}, {"value": 2}, {"value": 1}))
            self.assertTrue(any("Using stale cache" in note for note in notes))

    def test_failures_are_cached_and_not_retried(self):
        url = "https://example.test/missing.json"
        not_found = fw.urllib.error.HTTPError(url, 404, "Not Found", None, None)
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(fw.urllib.request, "urlopen", side_effect=not_found) as urlopen:
                for _ in range(3):
                    with self.assertRaises(RuntimeError):
                        fw.fetch_json(url, directory, 3600, 5, [])
            self.assertEqual(urlopen.call_count, 1)

            other = "https://example.test/down.json"
            with mock.patch.object(fw.urllib.request, "urlopen", side_effect=OSError("down")) as urlopen:
                for _ in range(3):
                    with self.assertRaises(RuntimeError):
                        fw.fetch_json(other, directory, 3600, 5, [])
            self.assertEqual(urlopen.call_count, 1)


class SeverityTests(unittest.TestCase):
    def test_sidecar_url_and_recommended_severity(self):
        with mock.patch.object(fw, "fetch_json", return_value={
            "Package": {"UpgradeRequirements": "Recommended"}
        }) as fetch:
            result = fw.package_severity(package("update.fwpkg"), REPO_URL, "", 10, 5, [])
        self.assertEqual(result, ("recommended", ""))
        self.assertEqual(fetch.call_args.args[0], "https://example.test/repo/current/update.json")

    def test_range_reader_reads_xml_with_few_small_requests(self):
        blob = make_fwpkg()
        server = FakeServer(blob)
        with mock.patch.object(fw.urllib.request, "urlopen", server):
            result = fw.package_xml_severity(package(), REPO_URL, 5)
        self.assertEqual(result, ("recommended", ""))
        self.assertLessEqual(len(server.requests), 4)
        self.assertGreater(len(blob), 600 * 1024)
        self.assertTrue(all(r.startswith("bytes=") for r in server.requests))

    def test_xml_type_of_change_maps_to_severity(self):
        for value, expected in (("0", "optional"), ("1", "recommended"), ("2", "critical")):
            with self.subTest(value), mock.patch.object(
                    fw, "HttpRangeFile", side_effect=lambda *a: io.BytesIO(make_fwpkg(type_of_change=value))):
                self.assertEqual(fw.package_xml_severity(package(), REPO_URL, 5), (expected, ""))

    def test_xml_uses_own_version_not_history_and_rejects_mismatch(self):
        with mock.patch.object(fw, "HttpRangeFile", side_effect=lambda *a: io.BytesIO(make_fwpkg(version="3.15"))):
            severity, reason = fw.package_xml_severity(package(version="3.14"), REPO_URL, 5)
        self.assertEqual(severity, "unknown")
        self.assertIn("does not match", reason)

    def test_server_without_range_support_is_unknown(self):
        with mock.patch.object(fw.urllib.request, "urlopen", FakeServer(make_fwpkg(), ranges=False)):
            severity, reason = fw.package_xml_severity(package(), REPO_URL, 5)
        self.assertEqual(severity, "unknown")
        self.assertIn("range requests", reason)

    def test_resolve_severity_falls_back_to_xml_and_caches_per_package(self):
        with tempfile.TemporaryDirectory() as store:
            with mock.patch.object(fw, "package_severity", return_value=("unknown", "404")) as sidecar, \
                 mock.patch.object(fw, "package_xml_severity", return_value=("critical", "")) as xml:
                first = fw.resolve_severity(package(), REPO_URL, store, 60, 5, [])
                second = fw.resolve_severity(package(), REPO_URL, store, 60, 5, [])
            self.assertEqual((first, second), (("critical", ""), ("critical", "")))
            self.assertEqual((sidecar.call_count, xml.call_count), (1, 1))

    def test_unknown_severity_is_retried_only_after_a_day(self):
        with tempfile.TemporaryDirectory() as store:
            with mock.patch.object(fw, "package_severity", return_value=("unknown", "404")), \
                 mock.patch.object(fw, "package_xml_severity", return_value=("unknown", "no xml")) as xml:
                fw.resolve_severity(package(), REPO_URL, store, 60, 5, [])
                fw.resolve_severity(package(), REPO_URL, store, 60, 5, [])
                self.assertEqual(xml.call_count, 1)
                later = time.time() + fw.UNKNOWN_RETRY_SECONDS + 1
                with mock.patch.object(fw.time, "time", return_value=later):
                    fw.resolve_severity(package(), REPO_URL, store, 60, 5, [])
                self.assertEqual(xml.call_count, 2)


class ManifestTests(unittest.TestCase):
    def write(self, store, name=None, **overrides):
        remote = {"schema": fw.REMOTE_SCHEMA, "refreshed_at": time.time(),
                  "packages": [fw.package_to_record(dict(package(), reboot="no", deviceclass="c",
                                                         minimum_active_version=""))],
                  "severities": {}}
        local = {"schema": fw.LOCAL_SCHEMA, "refreshed_at": time.time(),
                 "installed": [fw.installed_to_record(
                     {"name": "iLO", "version": "3.13", "targets": {"abc"}, "deviceclass": "ilo", "updateable": True})]}
        for file_name, manifest in ((fw.REMOTE_NAME, remote), (fw.LOCAL_NAME, local)):
            if name in (None, file_name):
                manifest.update(overrides)
            fw.atomic_write_json(os.path.join(store, file_name), manifest)

    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as store:
            self.write(store)
            remote = fw.read_remote_manifest(store)
            local = fw.read_local_manifest(store)
        self.assertEqual(remote["repo_packages"][0]["parsed_version"], (3, 14))
        self.assertEqual(remote["repo_packages"][0]["targets"], {"abc"})
        self.assertEqual(local["installed_items"][0]["parsed_version"], (3, 13))
        self.assertEqual(local["installed_items"][0]["targets"], {"abc"})

    def test_missing_or_invalid_manifest_raises(self):
        with tempfile.TemporaryDirectory() as store:
            with self.assertRaisesRegex(RuntimeError, "not found; run hpe_fw_manage.py --check$"):
                fw.read_remote_manifest(store)
            with self.assertRaisesRegex(RuntimeError, "not found; run hpe_fw_manage.py --check-local"):
                fw.read_local_manifest(store)
            cases = (
                (fw.read_remote_manifest, fw.REMOTE_NAME,
                 ({"schema": 99}, {"packages": [{"filename": "x"}]}, {"severities": []})),
                (fw.read_local_manifest, fw.LOCAL_NAME,
                 ({"schema": 99}, {"installed": [{"name": "x"}]}, {"installed": None})),
            )
            for reader, name, bad_values in cases:
                for bad in bad_values:
                    with self.subTest(name, bad=bad):
                        self.write(store, name, **bad)
                        with self.assertRaisesRegex(RuntimeError, "hpe_fw_manage.py --check"):
                            reader(store)


if __name__ == "__main__":
    unittest.main()
