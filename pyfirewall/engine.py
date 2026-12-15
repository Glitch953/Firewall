# pyfirewall - a small packet filtering firewall
# Copyright (c) 2026 Ahmad Alhalawani - MIT License (see LICENSE)

import logging
import time
from collections import defaultdict, deque
from dataclasses import dataclass

log = logging.getLogger("pyfirewall")


@dataclass
class Verdict:
    action: str   # allow, deny or drop
    reason: str


class Firewall:
    def __init__(self, rules, default="deny", stateful=True, conn_timeout=120.0,
                 syn_limit=0, syn_window=1.0, clock=time.monotonic):
        # stateful   - let replies back in for connections we already allowed
        # syn_limit  - max SYN packets per source ip per syn_window seconds,
        #              0 turns it off (basic syn flood protection)
        # clock      - only here so the tests can fake time
        self.rules = rules
        self.default = default
        self.stateful = stateful
        self.conn_timeout = conn_timeout
        self.syn_limit = syn_limit
        self.syn_window = syn_window
        self.clock = clock

        self.connections = {}              # flow key -> last time we saw it
        self.syn_times = defaultdict(deque)  # src ip -> recent syn timestamps
        self.stats = defaultdict(int)

    def inspect(self, pkt):
        now = self.clock()
        self.remove_old_connections(now)

        if self.is_syn_flood(pkt, now):
            return self.finish(pkt, Verdict("drop", "SYN rate limit exceeded"))

        key = pkt.flow_key()

        # part of a connection we already know about?
        if self.stateful and key in self.connections:
            if pkt.protocol == "tcp" and ("R" in pkt.flags or "F" in pkt.flags):
                del self.connections[key]   # connection is closing
            else:
                self.connections[key] = now
            return self.finish(pkt, Verdict("allow", "established connection"))

        # tcp that isn't a new connection and isn't a known one is junk
        if self.stateful and pkt.protocol == "tcp" and not is_syn(pkt):
            return self.finish(pkt, Verdict("drop", "invalid: no matching connection"))

        for rule in self.rules:
            if rule.matches(pkt):
                verdict = Verdict(rule.action, "rule: " + rule.text)
                if rule.action == "allow" and self.stateful:
                    self.connections[key] = now
                return self.finish(pkt, verdict, rule.log)

        return self.finish(pkt, Verdict(self.default, "default policy"))

    def remove_old_connections(self, now):
        old = [k for k, seen in self.connections.items()
               if now - seen > self.conn_timeout]
        for k in old:
            del self.connections[k]

    def is_syn_flood(self, pkt, now):
        if self.syn_limit == 0 or not is_syn(pkt):
            return False

        times = self.syn_times[pkt.src_ip]
        while times and now - times[0] > self.syn_window:
            times.popleft()
        times.append(now)

        return len(times) > self.syn_limit

    def finish(self, pkt, verdict, force_log=False):
        self.stats[verdict.action] += 1
        # always log blocked packets, allowed ones only if the rule says "log"
        if force_log or verdict.action != "allow":
            log.info("%s %s %s:%s -> %s:%s [%s] %s", verdict.action.upper(),
                     pkt.protocol, pkt.src_ip, pkt.src_port, pkt.dst_ip,
                     pkt.dst_port, pkt.flags or "-", verdict.reason)
        return verdict

    @property
    def active_connections(self):
        return len(self.connections)


def is_syn(pkt):
    # a SYN that starts a connection (SYN+ACK is a reply, doesn't count)
    return pkt.protocol == "tcp" and "S" in pkt.flags and "A" not in pkt.flags
