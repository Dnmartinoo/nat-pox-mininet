
import ipaddress
import time


IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17


class NatTableError(Exception):
    pass


class UnsupportedProtocolError(NatTableError):
    pass


class PortExhaustedError(NatTableError):
    pass


class NatEntry:
    def __init__(self, protocol, private_ip, private_port, remote_ip,
                 remote_port, public_ip, public_port, now):
        self.protocol = protocol
        self.private_ip = private_ip
        self.private_port = private_port
        self.remote_ip = remote_ip
        self.remote_port = remote_port
        self.public_ip = public_ip
        self.public_port = public_port
        self.created_at = now
        self.last_seen = now
        self.outbound_key = (protocol, private_ip, private_port, remote_ip, remote_port)
        self.inbound_key = (protocol, public_port, remote_ip, remote_port)


class NatTable:
    def __init__(self, public_ip, port_min=1024, port_max=65535,
                 tcp_idle_timeout=300, udp_idle_timeout=60, clock=None,
                 auto_expire=True, icmp_idle_timeout=60):
        self.public_ip = self._ip(public_ip)
        self.port_min = self._port(port_min)
        self.port_max = self._port(port_max)

        if self.port_min > self.port_max:
            raise ValueError("Invalid port range")
        if tcp_idle_timeout <= 0 or udp_idle_timeout <= 0 or icmp_idle_timeout <= 0:
            raise ValueError("Timeouts must be positive")
        if not isinstance(auto_expire, bool):
            raise ValueError("Invalid expiration mode")

        self.timeouts = {
            IPPROTO_TCP: tcp_idle_timeout,
            IPPROTO_UDP: udp_idle_timeout,
            IPPROTO_ICMP: icmp_idle_timeout,
        }
        self.clock = clock or time.monotonic
        self.auto_expire = auto_expire
        self.outbound = {}
        self.inbound = {}
        # En ICMP el "puerto" es el identificador del echo (ping)
        self.used_ports = {protocol: set() for protocol in self.timeouts}
        self.next_port = {protocol: port_min for protocol in self.timeouts}

    def _ip(self, address):
        return str(ipaddress.IPv4Address(str(address)))

    def _port(self, port):
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Invalid port")
        return port

    def _protocol(self, protocol):
        if isinstance(protocol, str):
            protocol = protocol.strip().lower()
            protocol = {"tcp": IPPROTO_TCP, "udp": IPPROTO_UDP,
                        "icmp": IPPROTO_ICMP}.get(protocol)
        if protocol not in (IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP):
            raise UnsupportedProtocolError("Only TCP, UDP and ICMP are supported")
        return protocol

    def _ident(self, protocol, value):
        # TCP/UDP: puerto 1-65535. ICMP: identificador del echo, 0-65535
        if protocol != IPPROTO_ICMP:
            return self._port(value)
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
            raise ValueError("Invalid ICMP identifier")
        return value

    def _now(self, now):
        return self.clock() if now is None else now

    def _allocate_port(self, protocol):
        for _ in range(self.port_max - self.port_min + 1):
            port = self.next_port[protocol]
            self.next_port[protocol] = self.port_min if port == self.port_max else port + 1
            if port not in self.used_ports[protocol]:
                self.used_ports[protocol].add(port)
                return port
        raise PortExhaustedError("No public ports available")

    def get_or_create(self, protocol, private_ip, private_port, remote_ip,
                      remote_port, now=None):
        protocol = self._protocol(protocol)
        private_ip = self._ip(private_ip)
        private_port = self._ident(protocol, private_port)
        remote_ip = self._ip(remote_ip)
        remote_port = self._ident(protocol, remote_port)
        now = self._now(now)

        if self.auto_expire:
            self.expire(now)

        key = (protocol, private_ip, private_port, remote_ip, remote_port)
        entry = self.outbound.get(key)

        if entry is not None:
            entry.last_seen = now
            return entry, False

        public_port = self._allocate_port(protocol)
        entry = NatEntry(
            protocol, private_ip, private_port, remote_ip,
            remote_port, self.public_ip, public_port, now
        )
        self.outbound[entry.outbound_key] = entry
        self.inbound[entry.inbound_key] = entry
        return entry, True

    def lookup_outbound(self, protocol, private_ip, private_port, remote_ip,
                        remote_port, now=None):
        protocol = self._protocol(protocol)
        key = (
            protocol, self._ip(private_ip), self._ident(protocol, private_port),
            self._ip(remote_ip), self._ident(protocol, remote_port)
        )
        now = self._now(now)

        if self.auto_expire:
            self.expire(now)

        entry = self.outbound.get(key)

        if entry is not None:
            entry.last_seen = now

        return entry

    def lookup_inbound(self, protocol, public_port, remote_ip, remote_port, now=None):
        protocol = self._protocol(protocol)
        key = (
            protocol, self._ident(protocol, public_port), self._ip(remote_ip),
            self._ident(protocol, remote_port)
        )
        now = self._now(now)

        if self.auto_expire:
            self.expire(now)

        entry = self.inbound.get(key)

        if entry is not None:
            entry.last_seen = now

        return entry

    def release(self, entry):
        if self.outbound.get(entry.outbound_key) is not entry:
            return False

        del self.outbound[entry.outbound_key]
        del self.inbound[entry.inbound_key]
        self.used_ports[entry.protocol].remove(entry.public_port)
        return True

    def release_outbound(self, protocol, private_ip, private_port, remote_ip,
                         remote_port):
        protocol = self._protocol(protocol)
        key = (
            protocol, self._ip(private_ip), self._ident(protocol, private_port),
            self._ip(remote_ip), self._ident(protocol, remote_port)
        )
        entry = self.outbound.get(key)
        return self.release(entry) if entry is not None else False

    def expire(self, now=None, protocols=None):
        # protocols: limita el vencimiento a esos protocolos (None = todos)
        now = self._now(now)
        expired = []
        if protocols is not None:
            protocols = {self._protocol(protocol) for protocol in protocols}

        for entry in list(self.outbound.values()):
            if protocols is not None and entry.protocol not in protocols:
                continue
            if now - entry.last_seen >= self.timeouts[entry.protocol]:
                self.release(entry)
                expired.append(entry)

        return expired

    def entries(self):
        return tuple(self.outbound.values())

    def used_port_count(self, protocol):
        return len(self.used_ports[self._protocol(protocol)])

    def __len__(self):
        return len(self.outbound)
