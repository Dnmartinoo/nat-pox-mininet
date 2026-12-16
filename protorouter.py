# Import some POX stuff
from pox.core import core                       # Main POX object
import pox.openflow.libopenflow_01 as of        # OpenFlow 1.0 library
from pox.lib.addresses import EthAddr, IPAddr   # Address types
from pox.lib.packet.ethernet import ethernet

from pox.lib.packet.arp import arp
from pox.lib.packet.icmp import icmp, echo, TYPE_ECHO_REQUEST, TYPE_ECHO_REPLY
from arp_table import ArpTable

import ipaddress

from network_config import (
    PRIVATE_NETWORK as PRIVATE_NETWORK_CIDR,
    PRIVATE_GATEWAY_IP,
    PRIVATE_GATEWAY_MAC,
    PUBLIC_GATEWAY_IP,
    PUBLIC_GATEWAY_MAC,
    PUBLIC_PORT
)

import struct
import time
from pox.lib.recoco import Timer
from nat_table import (NatTable, PortExhaustedError, IPPROTO_ICMP, IPPROTO_TCP,
                       IPPROTO_UDP)


log = core.getLogger()
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
RESET = "\033[0m"


def log_color(color, msg):
    log.info(f"{color}{msg}{RESET}")


PRIVATE_NETWORK = ipaddress.ip_network(
    PRIVATE_NETWORK_CIDR,
    strict=False
)

PRIVATE_SUBNET = IPAddr(str(PRIVATE_NETWORK.network_address))
PRIVATE_MASK = PRIVATE_NETWORK.prefixlen

PRIVATE_IP = IPAddr(PRIVATE_GATEWAY_IP)
PUBLIC_IP = IPAddr(PUBLIC_GATEWAY_IP)

PUBLIC_MAC = EthAddr(PUBLIC_GATEWAY_MAC)
PRIVATE_MAC = EthAddr(PRIVATE_GATEWAY_MAC)


def internet_checksum(data):
    # Checksum de Internet (RFC 1071). Se calcula acá porque el de POX falla
    # en Python 3 cuando la cantidad de bytes es impar.
    data = bytes(data)
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def rewrite_ping(data, eth_src, eth_dst, ip_src=None, ip_dst=None,
                 icmp_type=None, ident=None, ttl=None):
    # Devuelve una copia de la trama Ethernet/IPv4/ICMP con los campos
    # indicados reescritos y los checksums IP e ICMP recalculados
    frame = bytearray(data)
    ip = 14
    ihl = (frame[ip] & 0x0F) * 4
    total_length = struct.unpack("!H", frame[ip + 2:ip + 4])[0]
    start, end = ip + ihl, ip + total_length

    frame[0:6] = EthAddr(eth_dst).toRaw()
    frame[6:12] = EthAddr(eth_src).toRaw()
    if ip_src is not None:
        frame[ip + 12:ip + 16] = IPAddr(ip_src).toRaw()
    if ip_dst is not None:
        frame[ip + 16:ip + 20] = IPAddr(ip_dst).toRaw()
    if ttl is not None:
        frame[ip + 8] = ttl
    if icmp_type is not None:
        frame[start] = icmp_type
    if ident is not None:
        frame[start + 4:start + 6] = struct.pack("!H", ident)

    frame[ip + 10:ip + 12] = b"\0\0"
    frame[ip + 10:ip + 12] = struct.pack("!H", internet_checksum(frame[ip:start]))
    frame[start + 2:start + 4] = b"\0\0"
    frame[start + 2:start + 4] = struct.pack("!H", internet_checksum(frame[start:end]))
    return bytes(frame)


class ProtoRouter(object):
    

    def __init__(self, connection):
        self.connection = connection
        self.arp_table = ArpTable()
        self.pending_packets = {}
        self.pending_requests = {}
        self.pending_timer = None
        self.closed = False
        self.clock = time.monotonic
        self.nat_table = NatTable(str(PUBLIC_IP), auto_expire=False)
        self.next_cookie = 1
        self.flow_cookies = {}
        self.entry_flows = {}
        connection.addListeners(self)



    def _handle_PacketIn(self, event):
        packet = event.parsed

        if not packet.parsed:
            log.warning("Paquete no reconocido")
            return

        if packet.type == ethernet.ARP_TYPE:
            self.handle_arp(event)
        elif packet.type == ethernet.IP_TYPE:
            self.handle_ip(event)
        else:
            log.info("Protocolo no soportado")

    def handle_arp(self, event):
        packet = event.parsed
        request = packet.payload

        if request.hwtype != arp.HW_TYPE_ETHERNET:
            return

        if request.prototype != arp.PROTO_TYPE_IP:
            return

        
        if str(request.protosrc) != "0.0.0.0":
            self.arp_table.learn(
                str(request.protosrc),
                str(request.hwsrc),
                event.port
            )
            # Ya se conoce la MAC: se procesan los paquetes que la esperaban,
            # tanto del servidor público como de un host privado
            resolved_ip = str(request.protosrc)
            self.pending_requests.pop(resolved_ip, None)
            waiting = self.pending_packets.pop(resolved_ip, [])

            for saved_event in waiting:
                self.handle_ip(saved_event)



        if request.opcode != arp.REQUEST:
            return

        router_mac = None

        if event.port == PUBLIC_PORT and request.protodst == PUBLIC_IP:
            router_mac = PUBLIC_MAC
        elif event.port != PUBLIC_PORT and request.protodst == PRIVATE_IP:
            router_mac = PRIVATE_MAC

        if router_mac is None:
            return

        reply = arp()
        reply.hwtype = request.hwtype
        reply.prototype = request.prototype
        reply.hwlen = request.hwlen
        reply.protolen = request.protolen
        reply.opcode = arp.REPLY
        reply.hwsrc = router_mac
        reply.hwdst = request.hwsrc
        reply.protosrc = request.protodst
        reply.protodst = request.protosrc

        frame = ethernet()
        frame.type = ethernet.ARP_TYPE
        frame.src = router_mac
        frame.dst = request.hwsrc
        frame.payload = reply

        msg = of.ofp_packet_out()
        msg.data = frame.pack()
        msg.in_port = event.port
        msg.actions.append(
            of.ofp_action_output(port=of.OFPP_IN_PORT)
        )

        self.connection.send(msg)
        log.info("ARP Reply: %s -> %s", reply.protosrc, reply.protodst)


    
    def request_arp(self, target_ip):
        target_ip = IPAddr(str(target_ip))
        private = target_ip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK)

        source_ip = PRIVATE_IP if private else PUBLIC_IP
        source_mac = PRIVATE_MAC if private else PUBLIC_MAC
        broadcast = EthAddr("ff:ff:ff:ff:ff:ff")

        request = arp()
        request.hwtype = arp.HW_TYPE_ETHERNET
        request.prototype = arp.PROTO_TYPE_IP
        request.hwlen = 6
        request.protolen = 4
        request.opcode = arp.REQUEST
        request.hwsrc = source_mac
        request.hwdst = broadcast
        request.protosrc = source_ip
        request.protodst = target_ip

        frame = ethernet()
        frame.type = ethernet.ARP_TYPE
        frame.src = source_mac
        frame.dst = broadcast
        frame.payload = request

        msg = of.ofp_packet_out()
        msg.data = frame.pack()

        if private:
            msg.in_port = PUBLIC_PORT
            output_port = of.OFPP_FLOOD
        else:
            msg.in_port = of.OFPP_NONE
            output_port = PUBLIC_PORT

        msg.actions.append(of.ofp_action_output(port=output_port))
        self.connection.send(msg)


    
    def handle_ip(self, event):
        ip_pkt = event.parsed.payload
        in_port = event.port

        if ip_pkt.protocol == IPPROTO_ICMP:
            self.handle_icmp(event)
            return

        # El NAT traduce puertos de transporte: solo se soporta TCP, UDP e ICMP
        if ip_pkt.protocol not in (IPPROTO_TCP, IPPROTO_UDP):
            log.info("IP descartado: protocolo %s no soportado", ip_pkt.protocol)
            return

        if not hasattr(ip_pkt.payload, "srcport"):
            log.warning("IP descartado: encabezado TCP/UDP no reconocido")
            return

        if in_port != PUBLIC_PORT and ip_pkt.srcip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK):
            self.handle_outbound(event)
        elif in_port == PUBLIC_PORT and ip_pkt.dstip == PUBLIC_IP:
            self.handle_inbound(event)
        else:
            log.info("IP descartado: %s -> %s no corresponde al NAT",
                     ip_pkt.srcip, ip_pkt.dstip)

    def handle_outbound(self, event):
        # Paquete de un host privado hacia la red pública
        packet = event.parsed
        ip_pkt = packet.payload
        transport = ip_pkt.payload
        in_port = event.port

        self.arp_table.learn(
            str(ip_pkt.srcip),
            str(packet.src),
            in_port
        )

        destination_ip = str(ip_pkt.dstip)
        destination = self.arp_table.lookup(destination_ip)

        if destination is None:
            self.wait_for_arp(destination_ip, event)
            return

        if destination[1] != PUBLIC_PORT:
            return

        try:
            entry, created = self.nat_table.get_or_create(
                ip_pkt.protocol,
                str(ip_pkt.srcip),
                transport.srcport,
                destination_ip,
                transport.dstport
            )
        except PortExhaustedError:
            log.warning("NAT sin puertos públicos libres: se descarta %s:%s",
                        ip_pkt.srcip, transport.srcport)
            return

        if created:
            log.info("NAT nueva: proto %s %s:%s -> %s:%s (remoto %s:%s)",
                     entry.protocol, entry.private_ip, entry.private_port,
                     entry.public_ip, entry.public_port,
                     entry.remote_ip, entry.remote_port)

        out_actions = self.outbound_actions(entry, EthAddr(destination[0]))
        in_actions = self.inbound_actions(entry, packet.src, in_port)

        # Flujo saliente y entrante: el resto de la conexión la resuelve el switch
        self.install_entry_flow(
            entry,
            "outbound",
            self.outbound_match(entry, in_port),
            out_actions
        )

        self.install_entry_flow(
            entry,
            "inbound",
            self.inbound_match(entry),
            in_actions
        )
        self.send_packet(event, out_actions)

    def handle_inbound(self, event):
        # Paquete de la red pública dirigido a la IP pública del NAT
        ip_pkt = event.parsed.payload
        transport = ip_pkt.payload

        entry = self.nat_table.lookup_inbound(
            ip_pkt.protocol,
            transport.dstport,
            str(ip_pkt.srcip),
            transport.srcport
        )

        if entry is None:
            log.info("NAT sin traducción para %s:%s -> %s:%s, se descarta",
                     ip_pkt.srcip, transport.srcport,
                     ip_pkt.dstip, transport.dstport)
            return

        host = self.arp_table.lookup(entry.private_ip)

        if host is None:
            self.wait_for_arp(entry.private_ip, event)
            return

        in_actions = self.inbound_actions(entry, EthAddr(host[0]), host[1])
        self.install_entry_flow(
            entry,
            "inbound",
            self.inbound_match(entry),
            in_actions
        )
        self.send_packet(event, in_actions)

    # ------------------------------------------------------------------ ICMP
    # Solo se traducen pings (echo request / echo reply). El identificador del
    # echo cumple el papel del puerto: cada ping recibe un identificador
    # público propio. OpenFlow 1.0 no puede reescribir ese campo, así que no
    # se instalan flujos: el controlador traduce cada paquete ICMP.

    def handle_icmp(self, event):
        ip_pkt = event.parsed.payload
        message = ip_pkt.payload
        from_private = event.port != PUBLIC_PORT

        if not isinstance(message, icmp) or not isinstance(message.payload, echo):
            log.info("ICMP descartado: %s -> %s, solo se soporta ping",
                     ip_pkt.srcip, ip_pkt.dstip)
            return

        own_ips = (PRIVATE_IP, PUBLIC_IP) if from_private else (PUBLIC_IP,)
        private_src = ip_pkt.srcip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK)
        private_dst = ip_pkt.dstip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK)

        if message.type == TYPE_ECHO_REQUEST and ip_pkt.dstip in own_ips:
            self.answer_ping(event)
        elif (message.type == TYPE_ECHO_REQUEST and from_private
              and private_src and not private_dst):
            self.handle_icmp_outbound(event)
        elif (message.type == TYPE_ECHO_REPLY and not from_private
              and ip_pkt.dstip == PUBLIC_IP):
            self.handle_icmp_inbound(event)
        else:
            log.info("ICMP descartado: %s -> %s (tipo %s) no corresponde al NAT",
                     ip_pkt.srcip, ip_pkt.dstip, message.type)

    def answer_ping(self, event):
        # Responde los pings dirigidos a las IP del propio NAT
        packet = event.parsed
        request = packet.payload

        data = rewrite_ping(
            event.data,
            eth_src=PUBLIC_MAC if event.port == PUBLIC_PORT else PRIVATE_MAC,
            eth_dst=packet.src,
            ip_src=request.dstip,
            ip_dst=request.srcip,
            icmp_type=TYPE_ECHO_REPLY,
            ttl=64,
        )
        self.send_data(data, of.OFPP_IN_PORT, in_port=event.port)

    def handle_icmp_outbound(self, event):
        # Ping de un host privado hacia la red pública
        packet = event.parsed
        ip_pkt = packet.payload
        ping = ip_pkt.payload.payload

        self.arp_table.learn(str(ip_pkt.srcip), str(packet.src), event.port)

        destination_ip = str(ip_pkt.dstip)
        destination = self.arp_table.lookup(destination_ip)

        if destination is None:
            self.wait_for_arp(destination_ip, event)
            return

        if destination[1] != PUBLIC_PORT:
            return

        try:
            entry, created = self.nat_table.get_or_create(
                IPPROTO_ICMP, str(ip_pkt.srcip), ping.id, destination_ip, 0
            )
        except PortExhaustedError:
            log.warning("NAT sin identificadores ICMP libres: se descarta el ping de %s",
                        ip_pkt.srcip)
            return

        if created:
            log.info("NAT nueva: ICMP %s id %s -> %s id %s (remoto %s)",
                     entry.private_ip, entry.private_port,
                     entry.public_ip, entry.public_port, entry.remote_ip)

        data = rewrite_ping(
            event.data,
            eth_src=PUBLIC_MAC,
            eth_dst=destination[0],
            ip_src=entry.public_ip,
            ident=entry.public_port,
        )
        self.send_data(data, PUBLIC_PORT)

    def handle_icmp_inbound(self, event):
        # Respuesta a un ping, dirigida a la IP pública del NAT
        ip_pkt = event.parsed.payload
        ping = ip_pkt.payload.payload

        entry = self.nat_table.lookup_inbound(
            IPPROTO_ICMP, ping.id, str(ip_pkt.srcip), 0
        )

        if entry is None:
            log.info("NAT sin traducción para ICMP de %s con id %s, se descarta",
                     ip_pkt.srcip, ping.id)
            return

        host = self.arp_table.lookup(entry.private_ip)

        if host is None:
            self.wait_for_arp(entry.private_ip, event)
            return

        data = rewrite_ping(
            event.data,
            eth_src=PRIVATE_MAC,
            eth_dst=host[0],
            ip_dst=entry.private_ip,
            ident=entry.private_port,
        )
        self.send_data(data, host[1])

    def send_data(self, data, port, in_port=of.OFPP_NONE):
        # Envía por un puerto del switch un paquete armado por el controlador
        msg = of.ofp_packet_out()
        msg.data = data
        msg.in_port = in_port
        msg.actions.append(of.ofp_action_output(port=port))
        self.connection.send(msg)

    def expire_icmp(self):
        # Las entradas ICMP no tienen flujos que avisen: vencen por inactividad
        for entry in self.nat_table.expire(protocols=(IPPROTO_ICMP,)):
            log.info("NAT liberada: ICMP %s id %s -> id %s",
                     entry.private_ip, entry.private_port, entry.public_port)

    def tick(self):
        # Tareas periódicas (cada 1 s): reintentos de ARP y vencimiento de pings
        if self.closed:
            return
        self.check_pending()
        self.expire_icmp()

    def wait_for_arp(self, ip, event):
        # Guarda el paquete hasta resolver la MAC de ip y envía el ARP Request
        waiting = self.pending_packets.setdefault(ip, [])

        if len(waiting) >= 10:
            return

        waiting.append(event)

        if ip not in self.pending_requests:
            self.pending_requests[ip] = (self.clock(), 1)
            self.request_arp(ip)

    def outbound_match(self, entry, host_port):
        match = of.ofp_match()
        match.in_port = host_port
        match.dl_type = ethernet.IP_TYPE
        match.nw_proto = entry.protocol
        match.nw_src = IPAddr(entry.private_ip)
        match.tp_src = entry.private_port
        match.nw_dst = IPAddr(entry.remote_ip)
        match.tp_dst = entry.remote_port
        return match

    def inbound_match(self, entry):
        match = of.ofp_match()
        match.in_port = PUBLIC_PORT
        match.dl_type = ethernet.IP_TYPE
        match.nw_proto = entry.protocol
        match.nw_src = IPAddr(entry.remote_ip)
        match.tp_src = entry.remote_port
        match.nw_dst = IPAddr(entry.public_ip)
        match.tp_dst = entry.public_port
        return match

    def outbound_actions(self, entry, remote_mac):
        # Traduce origen privado -> público y reescribe MACs
        return [
            of.ofp_action_nw_addr.set_src(IPAddr(entry.public_ip)),
            of.ofp_action_tp_port.set_src(entry.public_port),
            of.ofp_action_dl_addr.set_src(PUBLIC_MAC),
            of.ofp_action_dl_addr.set_dst(remote_mac),
            of.ofp_action_output(port=PUBLIC_PORT),
        ]

    def inbound_actions(self, entry, host_mac, host_port):
        # Traduce destino público -> privado y reescribe MACs
        return [
            of.ofp_action_nw_addr.set_dst(IPAddr(entry.private_ip)),
            of.ofp_action_tp_port.set_dst(entry.private_port),
            of.ofp_action_dl_addr.set_src(PRIVATE_MAC),
            of.ofp_action_dl_addr.set_dst(host_mac),
            of.ofp_action_output(port=host_port),
        ]

    
    def install_entry_flow(self, entry, direction, match, actions):
        flows = self.entry_flows.setdefault(
            entry,
            {"outbound": set(), "inbound": set()}
        )

        if flows[direction]:
            return

        cookie = self.next_cookie
        self.next_cookie += 1

        flows[direction].add(cookie)
        self.flow_cookies[cookie] = (entry, direction)

        self.install_flow(match, actions, cookie, entry.protocol)

    def install_flow(self, match, actions, cookie, protocol):
        flow = of.ofp_flow_mod()
        flow.match = match
        flow.cookie = cookie
        flow.idle_timeout = self.nat_table.timeouts[protocol]
        flow.hard_timeout = 0
        flow.flags = of.OFPFF_SEND_FLOW_REM
        flow.actions = list(actions)
        self.connection.send(flow)

    def _handle_FlowRemoved(self, event):
        if self.closed:
            return
        
        cookie = event.ofp.cookie
        state = self.flow_cookies.pop(cookie, None)

        if state is None:
            return

        entry, direction = state
        flows = self.entry_flows.get(entry)

        if flows is None:
            return

        flows[direction].discard(cookie)

        if flows["outbound"] or flows["inbound"]:
            return

        del self.entry_flows[entry]

        if self.nat_table.release(entry):
            log.info(
                "NAT liberada: proto %s %s:%s -> %s:%s",
                entry.protocol,
                entry.private_ip,
                entry.private_port,
                entry.public_ip,
                entry.public_port
            )


    def send_packet(self, event, actions):
        # Reenvía el paquete que llegó al controlador con la misma traducción
        msg = of.ofp_packet_out()
        msg.data = event.data
        msg.in_port = event.port
        msg.actions = list(actions)
        self.connection.send(msg)

    
    def check_pending(self):
        if self.closed:
            return
        now = self.clock()

        for destination_ip, state in list(self.pending_requests.items()):
            last_request, attempts = state

            if now - last_request < 2:
                continue

            if attempts >= 3:
                dropped = len(self.pending_packets.pop(destination_ip, []))
                self.pending_requests.pop(destination_ip, None)
                log.warning(
                    "ARP sin respuesta para %s. Paquetes descartados: %s",
                    destination_ip,
                    dropped
                )
                continue

            self.pending_requests[destination_ip] = (now, attempts + 1)
            self.request_arp(destination_ip)

    def shutdown(self):
        if self.closed:
            return

        self.closed = True

        if self.pending_timer is not None:
            self.pending_timer.cancel()
            self.pending_timer = None

        self.pending_packets.clear()
        self.pending_requests.clear()

        for entry in self.nat_table.entries():
            self.nat_table.release(entry)

        self.flow_cookies.clear()
        self.entry_flows.clear()

    







def launch():
    routers = {}

    # Pedir al switch el paquete completo en cada PacketIn (por defecto POX pide
    # 128 bytes): el controlador reenvía y traduce paquetes a partir de esos datos
    core.openflow.miss_send_len = 0xffff

    def start_switch(event):
        dpid = event.dpid

        previous = routers.pop(dpid, None)

        if previous is not None:
            previous.shutdown()

        log.info("Iniciando ProtoRouter para switch %s", dpid)

        router = ProtoRouter(event.connection)
        router.pending_timer = Timer(
            1,
            router.tick,
            recurring=True
        )

        routers[dpid] = router

    def stop_switch(event):
        dpid = event.dpid
        router = routers.get(dpid)

        if router is None or router.connection is not event.connection:
            return

        del routers[dpid]
        router.shutdown()

        log.info("ProtoRouter detenido para switch %s", dpid)

    core.openflow.addListenerByName("ConnectionUp", start_switch)
    core.openflow.addListenerByName("ConnectionDown", stop_switch)


