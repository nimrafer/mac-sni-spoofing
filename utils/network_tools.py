import socket


def get_default_interface_ipv4(addr: str = "8.8.8.8") -> str:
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
    try:
        from scapy.all import conf

        iface = conf.route.route(addr)[0]
        return iface if iface else ""
    except Exception:
        return ""
