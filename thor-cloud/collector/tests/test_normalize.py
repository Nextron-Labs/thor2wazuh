import time
import unittest

from thor_cloud import normalize as n


def norm(**event):
    base = {"time": "2000-01-01T00:00:00Z", "hostname": "HOST", "level": "Info", "module": "Init",
            "message": "m", "log_version": "v2.0.0"}
    base.update(event)
    return n.normalize_event(base)


class Gates(unittest.TestCase):
    def test_debug_is_case_insensitive(self):
        self.assertTrue(n.is_debug({"level": "Debug"}))
        self.assertTrue(n.is_debug({"level": "debug"}))
        self.assertFalse(n.is_debug({"level": "Info"}))

    def test_only_v2(self):
        self.assertTrue(n.is_supported_version({"log_version": "v2.0.0"}))
        self.assertFalse(n.is_supported_version({"log_version": "v3.0.0"}))
        self.assertFalse(n.is_supported_version({}))

    def test_input_not_modified(self):
        raw = {"level": "Info", "file": "C:\\x", "hostname": "H"}
        n.normalize_event(raw)
        self.assertEqual(raw, {"level": "Info", "file": "C:\\x", "hostname": "H"})


class Cleaning(unittest.TestCase):
    def test_empty_null_and_no_time_values_are_removed(self):
        t = norm(description="", comment="  ", files=None, lastrun="0001-01-01T00:00:00Z", x=[], y={})
        for key in ("description", "comment", "files", "lastrun", "x", "y"):
            self.assertNotIn(key, t)

    def test_placeholders_per_key(self):
        t = norm(failure_command="not used", start="never", starts="0001/01/01", error=" / ",
                 reasons=[{"name": "r", "score": 70, "signature": {"ref": "(not set)", "author": "unknown"}}])
        for key in ("failure_command", "start", "starts", "error"):
            self.assertNotIn(key, t)
        self.assertNotIn("signature", t["reasons"])          # emptied signature object removed

    def test_placeholder_only_for_its_key(self):
        self.assertEqual(norm(entry="never")["entry"], "never")

    def test_empty_extension_is_kept(self):
        self.assertEqual(norm(file={"path": "/bin/x", "ext": ""})["file"]["ext"], "")

    def test_full_name_made_of_commas(self):
        self.assertNotIn("full_name", norm(full_name=",,,"))

    def test_epoch_start_in_any_zone(self):
        self.assertTrue(n.is_epoch_start("1970-01-01T00:00:00Z"))
        self.assertTrue(n.is_epoch_start("1970-01-01T01:00:00+01:00"))
        self.assertTrue(n.is_epoch_start("1969-12-31T19:00:00-05:00"))
        self.assertFalse(n.is_epoch_start("1970-01-01T00:00:01Z"))
        t = norm(module="ProcessConnections", created="1970-01-01T01:00:00+01:00", last_logon="1970-01-01T00:00:00Z")
        self.assertNotIn("created", t)
        self.assertNotIn("last_logon", t)
        self.assertIn("created", norm(module="Filescan", created="1970-01-01T00:00:00Z"))

    def test_image_without_path_is_removed(self):
        self.assertNotIn("image", norm(image={"path": " ", "type": "DIR"}))

    def test_list_mixing_objects_and_values_keeps_objects(self):
        t = norm(files=["text", {"path": "/a"}])
        self.assertEqual(t["files"], {"path": ["/a"]})


class ShapesAndTypes(unittest.TestCase):
    def test_text_file_archive_process(self):
        t = norm(file="C:\\a.exe", archive="/x.zip", process="NewProcessName: C:\\b.exe")
        self.assertEqual(t["file"], {"path": "C:\\a.exe"})
        self.assertEqual(t["archive"], {"path": "/x.zip"})
        self.assertEqual(t["process_text"], "NewProcessName: C:\\b.exe")
        self.assertNotIn("process", t)

    def test_duration_size_text(self):
        self.assertEqual(norm(duration="0 hours 0 mins 7 secs")["duration_text"], "0 hours 0 mins 7 secs")
        self.assertEqual(norm(duration=85942996123)["duration"], 85942996123)
        self.assertEqual(norm(size="0.69 KB")["size_text"], "0.69 KB")

    def test_active(self):
        self.assertIs(norm(active="TRUE")["active"], True)
        self.assertEqual(norm(active="9987")["session_active"], 9987)
        self.assertEqual(norm(active=42)["session_active"], 42)

    def test_license_host_and_installed_on_text(self):
        self.assertEqual(norm(license="portal.nextron-systems.com")["license_host"], "portal.nextron-systems.com")
        self.assertEqual(norm(license="/opt/thor/x.lic")["license"], "/opt/thor/x.lic")
        self.assertEqual(norm(installed_on="01/01/2000")["installed_on_text"], "01/01/2000")
        self.assertEqual(norm(installed_on="2000-01-01T00:00:00+02:00")["installed_on"], "2000-01-01T00:00:00+02:00")

    def test_sigtype(self):
        self.assertEqual(norm(sigtype=0)["signature_type"], "internal")
        self.assertEqual(norm(sigtype=1)["signature_type"], "custom")
        self.assertEqual(norm(sigtype="internal")["signature_type"], "internal")

    def test_booleans_and_numbers(self):
        t = norm(enabled="True", exec_flag="false", idle="7", pass_age="5717.51", listen_ports="445,5985, 47001")
        self.assertIs(t["enabled"], True)
        self.assertIs(t["execution_flag"], False)
        self.assertEqual(t["idle"], 7)
        self.assertEqual(t["password_age"], 5717.51)
        self.assertEqual(t["listen_ports"], [445, 5985, 47001])
        self.assertEqual(norm(exec_flag="maybe")["exec_flag"], "maybe")   # keeps THOR's name

    def test_user_split(self):
        t = norm(user="nextron, S-1-5-18, NT AUTHORITY\\SYSTEM, S-1-5-18")
        self.assertEqual(t["user"], ["nextron", "NT AUTHORITY\\SYSTEM"])
        self.assertEqual(t["user_id"], "S-1-5-18")
        self.assertEqual(norm(username="WIN$")["user"], "WIN$")
        self.assertEqual(norm(userid="0")["user_id"], "0")

    def test_firewall_rule(self):
        rule = ("rule_name: Edge (mDNS-In)  enabled: Yes  direction: In  profiles: Domain,Private,Public  "
                "grouping:   localip: Any  remoteip: Any  protocol: UDP  localport: 5353  remoteport: Any  "
                "edge_traversal: No  action: Allow")
        t = norm(module="Firewall", rule=rule)
        fw = t["firewall"]["rule"]
        self.assertEqual(fw["name"], "Edge (mDNS-In)")
        self.assertEqual(fw["profiles"], ["Domain", "Private", "Public"])
        self.assertNotIn("grouping", fw)
        self.assertEqual(fw["action"], "Allow")
        self.assertEqual(t["rule"], rule)                                   # the text is kept
        self.assertNotIn("firewall", norm(module="LogScan", rule=rule))


class Names(unittest.TestCase):
    def test_renames(self):
        t = norm(rip="10.0.0.1", rport=443, ppid=4, scanid="S-1", MFT_FILE_NAME_created="2000-01-01T00:00:00.0000000Z",
                 usnChangeTime="2000-01-01T00:00:00.0000000Z", apppath="C:\\a.exe", ref="x", var="PATH")
        self.assertEqual(t["remote_ip"], "10.0.0.1")
        self.assertEqual(t["remote_port"], 443)
        self.assertEqual(t["parent_pid"], 4)
        self.assertEqual(t["scan_id"], "S-1")
        self.assertEqual(t["ntfs"]["file_name"]["created"], "2000-01-01T00:00:00.0000000Z")
        self.assertEqual(t["usn_change_time"], "2000-01-01T00:00:00.0000000Z")
        self.assertEqual(t["app"]["path"], "C:\\a.exe")
        self.assertEqual(t["reference"], "x")
        self.assertEqual(t["variable"], "PATH")
        self.assertEqual(t["hostname"], "HOST")                 # THOR's spelling is kept

    def test_detail_and_reason_renames(self):
        t = norm(file={"path": "/a", "desc": "d", "firstbytes": "4d5a / MZ"},
                 reasons=[{"name": "YARA rule X", "score": 75, "sigclass": "YARA Rule", "sigtype": "internal",
                           "signature": {"rulename": "X", "ref": "https://a", "ruledate": "2000-01-01",
                                         "falsepositives": ["fp"], "tags": ["T1059_001"]},
                           "matched": [{"data": "x", "offset": 10}, {"data": "y"}]},
                          {"name": "Filename IOC", "score": 60, "sigclass": "Filename IOC", "sigtype": "custom",
                           "signature": {"ref": "-"}, "matched": [{"data": "z"}]}])
        self.assertEqual(t["file"]["description"], "d")
        self.assertEqual(t["file"]["first_bytes"], "4d5a / MZ")
        r = t["reasons"]
        self.assertEqual(r["name"], ["YARA rule X", "Filename IOC"])
        self.assertEqual(r["score"], [75, 60])
        self.assertEqual(r["signature_class"], ["YARA Rule", "Filename IOC"])
        self.assertEqual(r["signature"]["rule_name"], ["X"])
        self.assertEqual(r["signature"]["reference"], ["https://a"])
        self.assertEqual(r["signature"]["tags"], ["T1059_001"])
        self.assertEqual(r["matched"]["data"], ["x", "y", "z"])
        self.assertEqual(r["matched"]["offset"], [10])


class Hostile(unittest.TestCase):
    def test_firewall_parser_has_no_backtracking(self):
        block = "rule_name: x  enabled: x  direction: x  profiles: x  grouping: x  localip: x  remoteip: x  " \
                "protocol: x  localport: x  remoteport: x  edge_traversal: x"
        start = time.monotonic()
        self.assertIsNone(n.parse_firewall_rule("  ".join([block] * 40)))
        self.assertLess(time.monotonic() - start, 0.5)
        ok = block + "  action: Allow"
        self.assertEqual(n.parse_firewall_rule(ok)["action"], "Allow")

    def test_colliding_keys_stay_linear_and_unique(self):
        event = {"level": "Info", "module": "M", "log_version": "v2.0.0"}
        event.update({chr(0x4E00 + i): i for i in range(20000)})      # all sanitize to "_"
        start = time.monotonic()
        t = n.normalize_event(event)
        self.assertLess(time.monotonic() - start, 2.0)
        keys = [k for k in t if k.startswith("_")]
        self.assertEqual(len(keys), 20000)
        self.assertTrue(all(len(k) <= 64 for k in keys))


class UnexpectedTypes(unittest.TestCase):
    def test_values_of_unexpected_types_never_raise(self):
        odd = (3, 2.5, True, "text", ["a", 1], {"k": "v"}, [["x"]], [{"k": 1}, "y"])
        for value in odd:
            for key in ("level", "module", "reasons", "files", "file", "user", "userid", "active",
                        "license", "installed_on", "sigtype", "listen_ports", "rule", "process", "image",
                        "created", "hostname"):
                with self.subTest(key=key, value=value):
                    n.normalize_event({"level": "Info", "module": "Firewall", "log_version": "v2.0.0",
                                       "rule": "rule_name: x", key: value})

    def test_object_as_level_or_module_is_kept(self):
        t = norm(level={"name": "Alert"}, module=["Filescan"], created="1970-01-01T00:00:00Z")
        self.assertEqual(t["level"], {"name": "Alert"})
        self.assertEqual(t["module"], ["Filescan"])
        self.assertIn("created", t)

    def test_long_digit_strings_stay_text(self):
        t = norm(listen_ports="1" * 5000, idle="2" * 30, active="3" * 19)
        self.assertEqual(t["listen_ports"], ["1" * 5000])
        self.assertEqual(t["idle"], "2" * 30)
        self.assertEqual(t["session_active"], "3" * 19)
        self.assertEqual(norm(idle="7")["idle"], 7)

    def test_existing_firewall_rule_that_is_not_an_object(self):
        t = norm(module="Firewall", rule_name="x", firewall={"rule": "y"})
        self.assertEqual(t["firewall"], {"rule": "y"})

    def test_text_slot_that_already_holds_an_object(self):
        t = norm(reasons=[{"a_text": {"b": 1}, "a": True}, {"a": {"x": 1}}])
        self.assertEqual(t["reasons"], {"a_text": {"b": [1]}, "a_text_text": [True], "a": {"x": [1]}})
        t = norm(reasons=[{"a": {"b": 1}}, {"a_text": {"c": 1}}, {"a": 5}])
        self.assertEqual(t["reasons"], {"a": {"b": [1]}, "a_text": {"c": [1]}, "a_text_text": [5]})

    def test_reasons_and_files_that_are_not_lists(self):
        self.assertEqual(norm(reasons=3)["reasons"], 3)
        self.assertEqual(norm(files="C:\\a.exe")["files"], "C:\\a.exe")    # the guard moves it


class Transpose(unittest.TestCase):
    def test_order_of_items_does_not_matter(self):
        self.assertEqual(n.transpose([{"a": 2}, {"a": {"b": 1}}]), n.transpose([{"a": {"b": 1}}, {"a": 2}]))

    def test_object_and_value_under_same_key(self):
        out = n.transpose([{"a": {"b": 1}}, {"a": 2}])
        self.assertEqual(out, {"a": {"b": [1]}, "a_text": [2]})

    def test_keys_are_sanitized(self):
        t = norm(**{"weird key.with dots": 1})
        self.assertIn("weird_key_with_dots", t)


if __name__ == "__main__":
    unittest.main()
