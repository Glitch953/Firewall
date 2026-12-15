import unittest

from pyfirewall import Firewall, Packet, load_rules

RULES = """
default deny
drop in any from 203.0.113.0/24 to any
allow in tcp from any to 10.0.0.5:80
allow in tcp from any to 10.0.0.5:8000-8010
allow in udp from any to 10.0.0.5:53
"""


def fw(**kw):
    rules, default = load_rules(RULES)
    return Firewall(rules, default, **kw)


def P(line):
    return Packet.from_line(line)


class RuleTests(unittest.TestCase):
    def test_allow_matching_port(self):
        self.assertEqual(fw().inspect(P("in tcp 1.2.3.4:999 10.0.0.5:80 S")).action, "allow")

    def test_default_deny(self):
        self.assertEqual(fw().inspect(P("in tcp 1.2.3.4:999 10.0.0.5:81 S")).action, "deny")

    def test_port_range(self):
        f = fw()
        self.assertEqual(f.inspect(P("in tcp 1.2.3.4:1 10.0.0.5:8005 S")).action, "allow")
        self.assertEqual(f.inspect(P("in tcp 1.2.3.4:2 10.0.0.5:8011 S")).action, "deny")

    def test_cidr_drop_takes_precedence(self):
        self.assertEqual(fw().inspect(P("in tcp 203.0.113.50:1 10.0.0.5:80 S")).action, "drop")

    def test_protocol_mismatch(self):
        self.assertEqual(fw().inspect(P("in udp 1.2.3.4:1 10.0.0.5:80")).action, "deny")

    def test_bad_rule_reports_line(self):
        with self.assertRaisesRegex(ValueError, "line 2"):
            load_rules("default deny\nallow nonsense")

    def test_invalid_ip_rejected(self):
        with self.assertRaises(ValueError):
            Packet.from_line("in tcp 999.1.1.1:1 10.0.0.5:80 S")


class StatefulTests(unittest.TestCase):
    def test_reply_allowed_after_syn(self):
        f = fw()
        f.inspect(P("in tcp 1.2.3.4:5000 10.0.0.5:80 S"))
        self.assertEqual(f.inspect(P("out tcp 10.0.0.5:80 1.2.3.4:5000 SA")).action, "allow")

    def test_unsolicited_reply_dropped(self):
        self.assertEqual(fw().inspect(P("out tcp 10.0.0.5:80 1.2.3.4:5000 SA")).action, "drop")

    def test_stray_ack_dropped_as_invalid(self):
        f = fw()
        v = f.inspect(P("in tcp 1.2.3.4:5000 10.0.0.5:80 A"))
        self.assertEqual(v.action, "drop")
        self.assertEqual(f.active_connections, 0)

    def test_packet_after_close_dropped(self):
        f = fw()
        f.inspect(P("in tcp 1.2.3.4:5000 10.0.0.5:80 S"))
        f.inspect(P("in tcp 1.2.3.4:5000 10.0.0.5:80 F"))
        self.assertEqual(f.inspect(P("in tcp 1.2.3.4:5000 10.0.0.5:80 A")).action, "drop")

    def test_fin_clears_state(self):
        f = fw()
        f.inspect(P("in tcp 1.2.3.4:5000 10.0.0.5:80 S"))
        f.inspect(P("in tcp 1.2.3.4:5000 10.0.0.5:80 F"))
        self.assertEqual(f.active_connections, 0)

    def test_timeout(self):
        t = [0.0]
        f = fw(conn_timeout=10, clock=lambda: t[0])
        f.inspect(P("in tcp 1.2.3.4:5000 10.0.0.5:80 S"))
        t[0] = 11
        self.assertEqual(f.inspect(P("out tcp 10.0.0.5:80 1.2.3.4:5000 SA")).action, "drop")

    def test_stateless_mode(self):
        f = fw(stateful=False)
        f.inspect(P("in tcp 1.2.3.4:5000 10.0.0.5:80 S"))
        self.assertEqual(f.inspect(P("out tcp 10.0.0.5:80 1.2.3.4:5000 SA")).action, "deny")


class SynFloodTests(unittest.TestCase):
    def test_rate_limit(self):
        t = [0.0]
        f = fw(syn_limit=3, clock=lambda: t[0])
        results = [f.inspect(P(f"in tcp 6.6.6.6:{1000+i} 10.0.0.5:80 S")).action
                   for i in range(5)]
        self.assertEqual(results, ["allow"] * 3 + ["drop"] * 2)
        t[0] = 5   # window passes
        self.assertEqual(f.inspect(P("in tcp 6.6.6.6:2000 10.0.0.5:80 S")).action, "allow")


if __name__ == "__main__":
    unittest.main()
