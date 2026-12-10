"""Consistency checks across the Wazuh and RouterOS files.

Wazuh reads decoder, rule and ossec.conf files that have several top-level elements, so each file is
wrapped in one root element before parsing.
"""
import ipaddress
import os
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILT_IN_RULES = {"5712", "5720"}  # Wazuh sshd rules: brute force, multiple authentication failures


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def parse(*parts):
    return ET.fromstring("<root>" + read(*parts) + "</root>")


def ids(text):
    return {part.strip() for part in text.split(",") if part.strip()}


class WazuhFilesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.decoders = parse("wazuh", "decoders", "local_decoder.xml")
        cls.rules = parse("wazuh", "rules", "local_rules.xml").findall("./group/rule")
        cls.manager = parse("wazuh", "ossec.conf.manager-snippet.xml")
        cls.rule_ids = {rule.get("id") for rule in cls.rules}

    def test_agent_snippet_parses(self):
        location = parse("raspberry-pi", "wazuh-agent-localfile.xml").find("./localfile/location")
        self.assertEqual(location.text, "/var/log/mosquitto/mosquitto.log")

    def test_rule_ids_are_unique(self):
        found = [rule.get("id") for rule in self.rules]
        self.assertEqual(len(found), len(set(found)))
        self.assertEqual(len(found), 8)

    def test_every_decoded_as_names_a_decoder(self):
        names = {d.get("name") for d in self.decoders.findall("decoder")}
        for rule in self.rules:
            for ref in rule.findall("decoded_as"):
                self.assertIn(ref.text, names, "rule %s" % rule.get("id"))

    def test_child_decoders_have_a_parent(self):
        names = {d.get("name") for d in self.decoders.findall("decoder")}
        for decoder in self.decoders.findall("decoder"):
            parent = decoder.find("parent")
            if parent is not None:
                self.assertIn(parent.text, names)

    def test_rule_references_exist(self):
        for rule in self.rules:
            for tag in ("if_matched_sid", "if_sid"):
                for ref in rule.findall(tag):
                    self.assertTrue(ids(ref.text) <= self.rule_ids | BUILT_IN_RULES, "rule %s" % rule.get("id"))

    def test_escalation_group_is_used_by_some_rules(self):
        offence_rules = {rule.get("id") for rule in self.rules
                         if "iotshield_offense" in (rule.findtext("group") or "")}
        self.assertEqual(offence_rules, {"100201", "100250", "100260", "100271", "100280"})
        escalation = [rule for rule in self.rules if rule.findtext("if_matched_group") == "iotshield_offense"]
        self.assertEqual([rule.get("id") for rule in escalation], ["100300"])
        self.assertEqual(escalation[0].get("level"), "12")

    def test_active_responses_point_at_existing_rules_and_commands(self):
        commands = {c.findtext("name"): c.findtext("executable") for c in self.manager.findall("command")}
        self.assertEqual(commands, {"iotshield-respond": "iotshield-respond.py"})
        self.assertTrue(os.path.exists(os.path.join(ROOT, "wazuh", "active-response", "iotshield-respond.py")))
        for response in self.manager.findall("active-response"):
            self.assertTrue(ids(response.findtext("rules_id")) <= self.rule_ids | BUILT_IN_RULES)
            command = response.findtext("command")
            self.assertTrue(command in commands or command == "firewall-drop", command)

    def test_tier_2_and_tier_3_timeouts_match_the_script(self):
        # Wazuh's active-response timeout (seconds) and the router entry timeout in the script must agree.
        timeouts = {response.findtext("rules_id"): response.findtext("timeout")
                    for response in self.manager.findall("active-response")
                    if response.findtext("command") == "iotshield-respond"}
        self.assertEqual(timeouts, {"100250,100201": "600", "100300": "3600"})
        script = read("wazuh", "active-response", "iotshield-respond.py")
        tiers = dict((tier, value) for value, tier in re.findall(r'timeout, tier = "(\w+)", "(TIER-\d)"', script))
        seconds = {"m": 60, "h": 3600}
        as_seconds = {tier: str(int(value[:-1]) * seconds[value[-1]]) for tier, value in tiers.items()}
        self.assertEqual(as_seconds, {"TIER-2": timeouts["100250,100201"], "TIER-3": timeouts["100300"]})

    def test_job_5_rules_do_not_trigger_a_response(self):
        # Documented in docs/reference-vs-as-built.md. If the config is fixed, update that page too.
        wired = set()
        for response in self.manager.findall("active-response"):
            wired |= ids(response.findtext("rules_id"))
        offence_rules = {rule.get("id") for rule in self.rules
                         if "iotshield_offense" in (rule.findtext("group") or "")}
        self.assertEqual(offence_rules - wired, {"100260", "100271", "100280"})

    def test_whitelist_lines_are_networks(self):
        for line in read("wazuh", "lists", "iotshield_whitelist.txt").splitlines():
            line = line.split("#")[0].strip()
            if line:
                ipaddress.ip_network(line, strict=False)


class RouterFilesTest(unittest.TestCase):
    def test_each_router_log_prefix_has_a_decoder(self):
        decoders = parse("wazuh", "decoders", "local_decoder.xml")
        prematches = {d.findtext("prematch") for d in decoders.findall("decoder") if d.find("prematch") is not None}
        scripts = read("mikrotik", "02_firewall_ar.rsc") + read("mikrotik", "03_extra_detection.rsc")
        for prefix in ("IOT-ANOMALY", "PORTSCAN", "ICMP-FLOOD"):
            self.assertIn('log-prefix="%s"' % prefix, scripts)
            self.assertIn(prefix, prematches)

    def test_address_lists_match_the_response_script(self):
        script = read("wazuh", "active-response", "iotshield-respond.py")
        firewall = read("mikrotik", "02_firewall_ar.rsc")
        for name in ("wazuh_block", "iot_quarantine"):
            self.assertIn('"%s"' % name, script)
            self.assertIn("address-list=%s" % name, firewall)

    def test_continuation_lines_are_complete(self):
        # A line ending in a backslash must be followed by an indented continuation line.
        for name in sorted(os.listdir(os.path.join(ROOT, "mikrotik"))):
            lines = read("mikrotik", name).splitlines()
            for number, line in enumerate(lines):
                if line.endswith("\\"):
                    self.assertTrue(number + 1 < len(lines) and lines[number + 1].startswith("  "),
                                    "%s line %d" % (name, number + 1))

    def test_no_real_wifi_key(self):
        pattern = re.compile(r'(wpa2-pre-shared-key=|PASS = )"([^"]*)"')
        for folder in ("mikrotik", os.path.join("firmware", "esp32")):
            for directory, _, files in os.walk(os.path.join(ROOT, folder)):
                for name in files:
                    with open(os.path.join(directory, name), encoding="utf-8") as f:
                        for match in pattern.finditer(f.read()):
                            self.assertEqual(match.group(2), "CHANGE_ME_WIFI_PSK", name)


if __name__ == "__main__":
    unittest.main()
