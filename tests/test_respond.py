"""Unit tests for the IoT Shield active-response logic.

The scripts expect to run on a Wazuh manager: they write to /var/ossec and reach the router over SSH.
These tests point the log and whitelist paths at temporary files, replace subprocess.run with a fake,
and feed alerts on standard input the way Wazuh 4.x does. No router or Wazuh install is needed.
"""
import importlib.util
import io
import json
import os
import runpy
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AR_DIR = os.path.join(ROOT, "wazuh", "active-response")
COMMON = os.path.join(AR_DIR, "iotshield_common.py")
RESPOND = os.path.join(AR_DIR, "iotshield-respond.py")
WHITELIST = os.path.join(ROOT, "wazuh", "lists", "iotshield_whitelist.txt")


def load_common():
    spec = importlib.util.spec_from_file_location("iotshield_common", COMMON)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def alert(command, srcip=None, level=10, rule_id="100250"):
    """An active-response message in the Wazuh 4.x JSON format."""
    data = {} if srcip is None else {"srcip": srcip}
    return {
        "version": 1,
        "origin": {"name": "", "module": "wazuh-execd"},
        "command": command,
        "parameters": {
            "extra_args": [],
            "alert": {"rule": {"level": level, "id": rule_id}, "data": data},
            "program": "active-response/bin/iotshield-respond.py",
        },
    }


class Completed:
    def __init__(self, returncode=0, stderr=""):
        self.returncode = returncode
        self.stderr = stderr
        self.stdout = ""


class RespondTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.common = load_common()
        self.common.LOG_FILE = os.path.join(self.tmp, "active-responses.log")
        self.common.WHITELIST = os.path.join(self.tmp, "iotshield_whitelist.txt")
        shutil.copy(WHITELIST, self.common.WHITELIST)
        self.calls = []
        self.returncode = 0
        self._saved_module = sys.modules.get("iotshield_common")
        sys.modules["iotshield_common"] = self.common
        self._saved_path = list(sys.path)

    def tearDown(self):
        sys.path[:] = self._saved_path
        if self._saved_module is None:
            sys.modules.pop("iotshield_common", None)
        else:
            sys.modules["iotshield_common"] = self._saved_module
        shutil.rmtree(self.tmp)

    def fake_run(self, args, **kwargs):
        self.calls.append(args)
        return Completed(self.returncode, "connection refused" if self.returncode else "")

    def run_respond(self, message):
        """Run iotshield-respond.py with one message on stdin; return its exit code."""
        stdin = io.StringIO(message if isinstance(message, str) else json.dumps(message) + "\n")
        with mock.patch.object(self.common.subprocess, "run", side_effect=self.fake_run), \
                mock.patch("sys.stdin", stdin):
            try:
                runpy.run_path(RESPOND, run_name="__main__")
            except SystemExit as exit_:
                return exit_.code
        return 0

    def ssh_commands(self):
        return [args[-1] for args in self.calls if args[0] == "ssh"]

    def log(self):
        if not os.path.exists(self.common.LOG_FILE):
            return ""
        with open(self.common.LOG_FILE) as f:
            return f.read()

    def test_attacker_is_blocked_for_ten_minutes(self):
        self.assertEqual(self.run_respond(alert("add", "10.10.99.100", level=10, rule_id="100250")), 0)
        self.assertEqual(self.ssh_commands(), [
            '/ip firewall address-list add list=wazuh_block address=10.10.99.100 timeout=10m '
            'comment="IoTShield TIER-2"'])
        self.assertIn("BLOKIR-PENYERANG TIER-2 10.10.99.100 timeout=10m rule=100250 level=10", self.log())

    def test_iot_device_is_isolated_not_blocked(self):
        self.run_respond(alert("add", "10.10.30.10", level=10, rule_id="100201"))
        self.assertEqual(self.ssh_commands(), [
            '/ip firewall address-list add list=iot_quarantine address=10.10.30.10 timeout=10m '
            'comment="IoTShield TIER-2"'])
        self.assertIn("ISOLASI-PERANGKAT TIER-2 10.10.30.10", self.log())

    def test_level_12_escalates_to_one_hour(self):
        self.run_respond(alert("add", "10.10.99.100", level=12, rule_id="100300"))
        self.assertEqual(len(self.ssh_commands()), 1)
        self.assertIn("timeout=1h", self.ssh_commands()[0])
        self.assertIn('comment="IoTShield TIER-3"', self.ssh_commands()[0])
        self.assertIn("BLOKIR-PENYERANG TIER-3", self.log())

    def test_tier_3_without_a_bot_token_sends_no_notification(self):
        self.run_respond(alert("add", "10.10.99.100", level=12, rule_id="100300"))
        self.assertEqual([args for args in self.calls if args[0] == "curl"], [])

    def test_tier_3_with_a_bot_token_notifies(self):
        self.common.TG_TOKEN, self.common.TG_CHAT = "TEST-TOKEN", "42"
        self.run_respond(alert("add", "10.10.99.100", level=12, rule_id="100300"))
        curl = [args for args in self.calls if args[0] == "curl"]
        self.assertEqual(len(curl), 1)
        self.assertIn("https://api.telegram.org/botTEST-TOKEN/sendMessage", curl[0])
        self.assertIn("chat_id=42", curl[0])

    def test_tier_2_never_notifies(self):
        self.common.TG_TOKEN, self.common.TG_CHAT = "TEST-TOKEN", "42"
        self.run_respond(alert("add", "10.10.99.100", level=10))
        self.assertEqual([args for args in self.calls if args[0] == "curl"], [])

    def test_whitelisted_subnet_is_skipped(self):
        self.assertEqual(self.run_respond(alert("add", "10.10.10.7", level=12, rule_id="100300")), 0)
        self.assertEqual(self.calls, [])
        self.assertIn("SKIP 10.10.10.7 (whitelist) rule=100300", self.log())

    def test_whitelisted_single_address_is_skipped(self):
        self.run_respond(alert("add", "10.10.20.10", level=10))
        self.assertEqual(self.calls, [])
        self.assertIn("SKIP 10.10.20.10", self.log())

    def test_address_next_to_a_whitelisted_one_is_not_skipped(self):
        self.run_respond(alert("add", "10.10.20.11", level=10))
        self.assertEqual(len(self.ssh_commands()), 1)

    def test_missing_whitelist_file_blocks_as_usual(self):
        os.remove(self.common.WHITELIST)
        self.run_respond(alert("add", "10.10.10.7", level=10))
        self.assertEqual(len(self.ssh_commands()), 1)

    def test_delete_releases_every_entry_for_the_address(self):
        self.run_respond(alert("delete", "10.10.99.100", level=10))
        self.assertEqual(self.ssh_commands(), [
            ':foreach i in=[/ip firewall address-list find list=wazuh_block address=10.10.99.100] '
            'do={/ip firewall address-list remove $i}'])
        self.assertIn("RELEASE 10.10.99.100 dari wazuh_block", self.log())

    def test_delete_of_an_iot_device_uses_the_quarantine_list(self):
        self.run_respond(alert("delete", "10.10.30.10"))
        self.assertIn("list=iot_quarantine", self.ssh_commands()[0])

    def test_alert_without_srcip_does_nothing(self):
        self.assertEqual(self.run_respond(alert("add", None)), 0)
        self.assertEqual(self.calls, [])
        self.assertIn("srcip kosong", self.log())

    def test_invalid_json_exits_with_an_error(self):
        self.assertEqual(self.run_respond("not json\n"), 1)
        self.assertEqual(self.calls, [])
        self.assertIn("gagal parse JSON", self.log())

    def test_ssh_failure_is_logged(self):
        self.returncode = 255
        self.run_respond(alert("add", "10.10.99.100", level=10))
        self.assertIn("SSH error rc=255: connection refused", self.log())

    def test_ssh_uses_the_manager_key_and_the_router_user(self):
        self.run_respond(alert("add", "10.10.99.100", level=10))
        args = self.calls[0]
        self.assertEqual(args[:3], ["ssh", "-i", "/var/ossec/.ssh/mikrotik_key"])
        self.assertEqual(args[-2], "wazuh-ar@10.10.10.1")


class HelperTest(unittest.TestCase):
    def setUp(self):
        self.common = load_common()

    def test_iot_subnet_membership(self):
        self.assertTrue(self.common.is_iot_device("10.10.30.10"))
        self.assertTrue(self.common.is_iot_device("10.10.30.255"))
        self.assertFalse(self.common.is_iot_device("10.10.31.1"))
        self.assertFalse(self.common.is_iot_device("not an address"))

    def test_whitelist_ignores_comments_and_bad_lines(self):
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, "list.txt")
            with open(path, "w") as f:
                f.write("# comment only\n\nnot-a-network\n192.168.5.0/24   # lab admins\n")
            self.common.WHITELIST = path
            self.assertTrue(self.common.is_whitelisted("192.168.5.20"))
            self.assertFalse(self.common.is_whitelisted("192.168.6.20"))
            self.assertFalse(self.common.is_whitelisted("garbage"))
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
