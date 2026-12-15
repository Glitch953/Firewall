# pyfirewall - a small packet filtering firewall
# Copyright (c) 2026 Ahmad Alhalawani - MIT License (see LICENSE)

# usage:
#   python -m pyfirewall check -r rules.conf -t traffic.txt
#   python -m pyfirewall test  -r rules.conf "in tcp 1.2.3.4:5555 10.0.0.5:22 S"

import argparse
import logging
import sys

from .engine import Firewall
from .packet import Packet
from .rules import load_rules


def make_firewall(args):
    with open(args.rules) as f:
        rules, default = load_rules(f.read())
    return Firewall(rules, default, stateful=not args.stateless,
                    syn_limit=args.syn_limit)


def cmd_check(args):
    fw = make_firewall(args)

    source = sys.stdin if args.traffic == "-" else open(args.traffic)
    with source:
        for number, raw in enumerate(source, 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                pkt = Packet.from_line(line)
            except ValueError as e:
                print("line %d: %s" % (number, e), file=sys.stderr)
                continue

            verdict = fw.inspect(pkt)
            print("%-5s | %-55s | %s" % (verdict.action.upper(), line, verdict.reason))

    s = fw.stats
    print("\nallowed=%d denied=%d dropped=%d tracked_connections=%d" %
          (s["allow"], s["deny"], s["drop"], fw.active_connections))
    return 0


def cmd_test(args):
    fw = make_firewall(args)
    verdict = fw.inspect(Packet.from_line(args.packet))
    print("%s  (%s)" % (verdict.action.upper(), verdict.reason))
    # exit code 0 only when the packet is allowed, handy for scripts
    return 0 if verdict.action == "allow" else 1


def add_common_options(parser):
    parser.add_argument("-r", "--rules", required=True, help="rules file")
    parser.add_argument("--stateless", action="store_true",
                        help="turn off connection tracking")
    parser.add_argument("--syn-limit", type=int, default=0,
                        help="max SYNs per second per source ip (0 = off)")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="pyfirewall",
                                     description="small packet filtering firewall")
    sub = parser.add_subparsers(dest="cmd", required=True)

    check = sub.add_parser("check", help="run a traffic file through the firewall")
    add_common_options(check)
    check.add_argument("-t", "--traffic", required=True,
                       help="traffic file, or - for stdin")
    check.set_defaults(func=cmd_check)

    test = sub.add_parser("test", help="try a single packet")
    add_common_options(test)
    test.add_argument("packet", help='for example "in tcp 1.2.3.4:5555 10.0.0.5:22 S"')
    test.set_defaults(func=cmd_test)

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s",
                        stream=sys.stderr)

    try:
        return args.func(args)
    except (ValueError, OSError) as e:
        print("error:", e, file=sys.stderr)
        return 2
