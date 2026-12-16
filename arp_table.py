
import ipaddress
import re
import time


class ArpTable:
    def __init__(self, ttl=120, clock=None):
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or ttl <= 0:
            raise ValueError("Invalid ARP timeout")

        self.ttl = ttl
        self.clock = clock or time.monotonic
        self.entries = {}

    def _ip(self, ip):
        return str(ipaddress.IPv4Address(str(ip)))

    def _mac(self, mac):
        mac = str(mac).lower()

        if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac) is None:
            raise ValueError("Invalid MAC address")

        return mac

    def _port(self, port):
        if isinstance(port, bool) or not isinstance(port, int) or port <= 0:
            raise ValueError("Invalid switch port")

        return port

    def _now(self, now):
        return self.clock() if now is None else now

    def learn(self, ip, mac, port, now=None):
        ip = self._ip(ip)
        mac = self._mac(mac)
        port = self._port(port)
        now = self._now(now)

        self.expire(now)
        self.entries[ip] = (mac, port, now)

    def lookup(self, ip, now=None):
        ip = self._ip(ip)
        self.expire(now)

        entry = self.entries.get(ip)

        if entry is None:
            return None

        return entry[0], entry[1]

    def forget(self, ip):
        return self.entries.pop(self._ip(ip), None) is not None

    def expire(self, now=None):
        now = self._now(now)
        expired = []

        for ip, (_, _, last_seen) in list(self.entries.items()):
            if now - last_seen >= self.ttl:
                del self.entries[ip]
                expired.append(ip)

        return expired

    def __len__(self):
        return len(self.entries)
