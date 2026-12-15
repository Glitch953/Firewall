# pyfirewall - a small packet filtering firewall
# Copyright (c) 2026 Ahmad Alhalawani - MIT License (see LICENSE)

# Rule format, one per line ('#' starts a comment):
#
#   <action> <direction> <proto> from <src> to <dst> [log]
#
#   action    : allow, deny or drop
#   direction : in, out or any
#   proto     : tcp, udp, icmp or any
#   src, dst  : any, an ip or a cidr, optionally with :port or :low-high
#               (10.0.0.0/8   192.168.1.5:22   any:1024-65535)
#
# plus one special line:  default <allow|deny|drop>

from dataclasses import dataclass
from ipaddress import ip_address, ip_network

ACTIONS = ("allow", "deny", "drop")


@dataclass(frozen=True)
class Endpoint:
    network: object = None   # None means any ip
    port_lo: int = 0
    port_hi: int = 65535

    def matches(self, ip, port):
        if self.network is not None and ip_address(ip) not in self.network:
            return False
        return self.port_lo <= port <= self.port_hi

    @classmethod
    def parse(cls, text):
        ip_part = text
        port_part = None
        if text.count(":") == 1:
            ip_part, port_part = text.split(":")

        network = None
        if ip_part != "any":
            network = ip_network(ip_part, strict=False)

        lo, hi = 0, 65535
        if port_part:
            if "-" in port_part:
                lo, hi = [int(x) for x in port_part.split("-")]
            else:
                lo = hi = int(port_part)
            if not (0 <= lo <= hi <= 65535):
                raise ValueError("bad port range: " + port_part)

        return cls(network, lo, hi)


@dataclass(frozen=True)
class Rule:
    action: str
    direction: str
    protocol: str
    src: Endpoint
    dst: Endpoint
    log: bool = False
    text: str = ""

    def matches(self, pkt):
        if self.direction != "any" and self.direction != pkt.direction:
            return False
        if self.protocol != "any" and self.protocol != pkt.protocol:
            return False
        if not self.src.matches(pkt.src_ip, pkt.src_port):
            return False
        return self.dst.matches(pkt.dst_ip, pkt.dst_port)


def parse_rule(line):
    tokens = line.split()

    log = False
    if tokens and tokens[-1] == "log":
        log = True
        tokens = tokens[:-1]

    if len(tokens) != 7 or tokens[3] != "from" or tokens[5] != "to":
        raise ValueError("invalid rule: " + line)

    action, direction, proto, _, src, _, dst = tokens

    if action not in ACTIONS:
        raise ValueError("unknown action: " + action)
    if direction not in ("in", "out", "any"):
        raise ValueError("unknown direction: " + direction)
    if proto not in ("tcp", "udp", "icmp", "any"):
        raise ValueError("unknown protocol: " + proto)

    return Rule(action, direction, proto, Endpoint.parse(src),
                Endpoint.parse(dst), log, line.strip())


def load_rules(text):
    # returns (list of rules, default action)
    rules = []
    default = "deny"

    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            if line.startswith("default"):
                default = line.split()[1]
                if default not in ACTIONS:
                    raise ValueError("unknown default action: " + default)
            else:
                rules.append(parse_rule(line))
        except (ValueError, IndexError) as e:
            raise ValueError("line %d: %s" % (number, e)) from None

    return rules, default
