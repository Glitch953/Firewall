# pyfirewall - a small packet filtering firewall
# Copyright (c) 2026 Ahmad Alhalawani - MIT License (see LICENSE)

from dataclasses import dataclass
from ipaddress import ip_address


@dataclass(frozen=True)
class Packet:
    src_ip: str
    dst_ip: str
    protocol: str          # tcp, udp or icmp
    src_port: int = 0
    dst_port: int = 0
    direction: str = "in"  # in or out
    flags: str = ""        # tcp flags like S, SA, A, F, R

    def __post_init__(self):
        # ip_address() raises ValueError if the ip is garbage
        ip_address(self.src_ip)
        ip_address(self.dst_ip)

        if self.protocol not in ("tcp", "udp", "icmp"):
            raise ValueError("unsupported protocol: " + self.protocol)
        if self.direction not in ("in", "out"):
            raise ValueError("bad direction: " + self.direction)
        for port in (self.src_port, self.dst_port):
            if port < 0 or port > 65535:
                raise ValueError("bad port: " + str(port))

    def flow_key(self):
        # same key for both directions, so replies match the original packet
        a = (self.src_ip, self.src_port)
        b = (self.dst_ip, self.dst_port)
        return (self.protocol,) + tuple(sorted([a, b]))

    @classmethod
    def from_line(cls, line):
        # format: <dir> <proto> <src>[:port] <dst>[:port] [flags]
        parts = line.split()
        if len(parts) < 4:
            raise ValueError("bad packet line: " + line)

        direction, proto, src, dst = parts[:4]
        flags = parts[4] if len(parts) > 4 else ""

        src_ip, src_port = split_addr(src)
        dst_ip, dst_port = split_addr(dst)

        return cls(src_ip, dst_ip, proto.lower(), src_port, dst_port,
                   direction.lower(), flags.upper())


def split_addr(addr):
    # "1.2.3.4:80" -> ("1.2.3.4", 80), "1.2.3.4" -> ("1.2.3.4", 0)
    if ":" in addr:
        ip, port = addr.rsplit(":", 1)
        return ip, int(port)
    return addr, 0
