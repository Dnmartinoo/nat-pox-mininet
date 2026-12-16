#!/usr/bin/python3

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel

from network_config import (
    CONTROLLER_IP,
    CONTROLLER_PORT,
    PUBLIC_HOST_IP,
    PUBLIC_HOST_MAC,
    PUBLIC_GATEWAY_IP,
    PRIVATE_HOSTS,
    PRIVATE_GATEWAY_IP
)


#                                      Tráfico Saliente
#
#                                      <---------------
#
#                           Red Pública                Red Privada
#
#
#                              port 1                     port 2
#        ┌───────┐     IP:  200.0.0.254        /\  IP: 192.168.1.254          ┌───────┐
#        │       │     MAC: 00.00.00.aa.aa.aa /  \ MAC:00.00.00.bb.bb.bb      │       │
#        │  h1   ├───────────────────────────/ s1 \───────────────────────────│  h2   │
#        └───────┘                           \    /                           └───────┘
#       /       /                             \  /                           /       /
#      ─────────                               \/                           ─────────
#  IP:  200.0.0.1/24                                                    IP:  192.168.1.2/24
#  DG:  200.0.0.254                                                     DG:  192.168.1.254
#  MAC: 00:00:00:00:00:01                                               MAC: 00:00:00:00:00:02
#
#  Hosts privados adicionales (también en la red privada, DG 192.168.1.254):
#    h3 (port 3): IP 192.168.1.3/24, MAC 00:00:00:00:00:03
#    h4 (port 4): IP 192.168.1.4/24, MAC 00:00:00:00:00:04
#
#  Los valores del diagrama son los de network_config.py, que es la fuente de
#  verdad: si se cambian ahí, la topología y el controlador toman los nuevos.
#  h1 se conecta primero para que la interfaz pública sea el puerto 1.
#


class NATTopo(Topo):
    def build(self):
        s1 = self.addSwitch('s1')

        h1 = self.addHost(
            'h1',
            ip=PUBLIC_HOST_IP,
            mac=PUBLIC_HOST_MAC,
            defaultRoute=f'via {PUBLIC_GATEWAY_IP}'
        )

        self.addLink(h1, s1)

        for name, config in PRIVATE_HOSTS.items():
            host = self.addHost(
                name,
                ip=config["ip"],
                mac=config["mac"],
                defaultRoute=f'via {PRIVATE_GATEWAY_IP}'
            )

            self.addLink(host, s1)


def run():
    topo = NATTopo()

    net = Mininet(
        topo=topo,
        controller=None,
        link=TCLink
    )

    net.addController(
        'c0',
        controller=RemoteController,
        ip=CONTROLLER_IP,
        port=CONTROLLER_PORT
    )

    net.start()

    try:
        for host in net.hosts:
            host.cmd("sysctl -w net.ipv6.conf.all.disable_ipv6=1")
            host.cmd("sysctl -w net.ipv6.conf.default.disable_ipv6=1")
            host.cmd("sysctl -w net.ipv6.conf.lo.disable_ipv6=1")

        s1 = net.get('s1')

        s1.cmd("sysctl -w net.ipv6.conf.all.disable_ipv6=1")
        s1.cmd("sysctl -w net.ipv6.conf.default.disable_ipv6=1")
        s1.cmd("sysctl -w net.ipv6.conf.lo.disable_ipv6=1")

        CLI(net)

    finally:
        net.stop()


if __name__ == '__main__':
    setLogLevel('info')
    run()
