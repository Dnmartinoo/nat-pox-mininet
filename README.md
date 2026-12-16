# NAT/PAT with POX and Mininet

An academic software-defined networking router implementing address and port
translation with POX/OpenFlow and a reproducible Mininet topology.

## Problem and features

Several private hosts must communicate with a public host while sharing the
router's public address. The controller maintains translation state and handles
traffic in both directions.

- NAT/PAT for TCP and UDP, plus ICMP echo translation.
- Port allocation, inbound/outbound lookup and expiration of translation entries.
- ARP learning and expiration, with replies for the router's interfaces.
- Shared topology configuration for private/public addresses and switch ports.

## Architecture and technical decisions

```text
private hosts h2/h3/h4 -- OpenFlow switch -- public host h1
                              |
                         POX controller
                    NAT table + ARP table
```

The POX controller processes packets and installs OpenFlow rules. NAT and ARP
tables are separate modules; `network_config.py` supplies the same network values
to the controller and the topology. This makes mapping/expiration logic explicit
and keeps topology changes in one place.

## Stack and structure

Python 3, POX, OpenFlow 1.0 and Mininet on Linux (or a Linux VM).

```text
protorouter.py       controller and protocol handling
nat_table.py         NAT/PAT allocation, lookups and expiration
arp_table.py         ARP learning and cache expiration
network_config.py   topology and addressing configuration
topo.py             Mininet topology
scripts/setup_pox.sh pinned POX checkout and documented Python 3 compatibility fix
docs/               academic assignment
```

## Installation

Install Python 3, Git and Mininet in a Linux environment. Mininet needs network
namespaces and root permissions; it does not run natively on Windows.

```bash
bash scripts/setup_pox.sh
```

This clones the official `noxrepo/pox` dependency into ignored `.deps/pox`, pins
commit `5f82461e01f8822bd7336603b361bff4ffbd2380`, applies the original local
Python 3 bytes fix in `pox/lib/util.py`, and links the four controller modules.
POX remains a third-party dependency with its own license and authors.

## Execution and validation

Start the controller from the repository root:

```bash
python3 .deps/pox/pox.py log.level --DEBUG protorouter
```

In another terminal:

```bash
sudo python3 topo.py
```

From the Mininet CLI, verify private-to-public ICMP and TCP traffic:

```text
h2 ping -c 3 h1
h2 ping -c 3 192.168.1.254
h1 iperf -s &
h2 iperf -c 200.0.0.1 -t 5
```

Stop Mininet with `exit`. Automated NAT test suites are maintained locally and
are intentionally absent from this public snapshot. Manual Mininet validation
must be run on the documented Linux environment; the publication report states
which local validations were actually executed.

## Academic context and team contributions

Trabajo Práctico 2, Redes de Computadoras (TA-048), FIUBA (Universidad de Buenos
Aires). Collaborative work by Martino De Ninis, Tomás García Alimena and Rodrigo
Spano, as recorded by the original Git history. The controller, NAT/ARP behavior
and topology are presented as team work. The snapshot omits the original history
and private tests; it does not imply exclusive authorship.
