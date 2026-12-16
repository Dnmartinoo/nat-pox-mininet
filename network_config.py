PUBLIC_HOST_IP = "200.0.0.1/24"
PUBLIC_HOST_MAC = "00:00:00:00:00:01"

PUBLIC_GATEWAY_IP = "200.0.0.254"
PUBLIC_GATEWAY_MAC = "00:00:00:aa:aa:aa"
PUBLIC_PORT = 1

PRIVATE_NETWORK = "192.168.1.0/24"
PRIVATE_GATEWAY_IP = "192.168.1.254"
PRIVATE_GATEWAY_MAC = "00:00:00:bb:bb:bb"

PRIVATE_HOSTS = {
    "h2": {
        "ip": "192.168.1.2/24",
        "mac": "00:00:00:00:00:02"
    },
    "h3": {
        "ip": "192.168.1.3/24",
        "mac": "00:00:00:00:00:03"
    },
    "h4": {
        "ip": "192.168.1.4/24",
        "mac": "00:00:00:00:00:04"
    }
}

CONTROLLER_IP = "127.0.0.1"
CONTROLLER_PORT = 6633