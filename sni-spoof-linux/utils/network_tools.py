import socket


def get_default_interface_ipv4(addr: str = "8.8.8.8") -> str:
    """Return the local IPv4 address of the interface that would be used
    to reach *addr*.  Works by opening a UDP socket (no actual traffic)
    and inspecting the bound address."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((addr, 53))
    except OSError:
        return ""
    else:
        return s.getsockname()[0]
    finally:
        s.close()


def get_interface_name_for_destination(addr: str) -> str:
    """Return the Linux network interface name (e.g. ``eth0``) that
    the kernel would use to reach *addr*, according to the Scapy
    routing table."""
    try:
        from scapy.all import conf

        iface = conf.route.route(addr)[0]
        return iface if iface else ""
    except Exception:
        return ""
