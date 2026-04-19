"""SNI-Spoofing Proxy — Linux Server Edition

Listens on a local TCP port and, for every incoming connection, opens
an outgoing TCP connection to the configured destination.  During the
TCP 3-way handshake of the outgoing connection a **fake TLS ClientHello**
carrying a whitelisted SNI is injected with a deliberately wrong TCP
sequence number (the ``wrong_seq`` method).

DPI middleboxes see the allowed SNI and let the flow pass, while the
real server silently drops the out-of-window segment.  After injection,
data is relayed bidirectionally between the client and the server.
"""

import asyncio
import json
import os
import resource
import socket
import sys
import threading
import traceback

from fake_tcp import FakeInjectiveConnection, FakeTcpInjector
from utils.network_tools import (
    get_default_interface_ipv4,
    get_interface_name_for_destination,
)
from utils.packet_templates import ClientHelloMaker


# -------------------------------------------------------------------- #
#  Helpers                                                              #
# -------------------------------------------------------------------- #

def get_base_dir() -> str:
    """Return the directory that contains this script (or the frozen
    binary when packaged with PyInstaller)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def set_tcp_keepalive(
    sock: socket.socket,
    idle: int = 11,
    intvl: int = 2,
    cnt: int = 3,
) -> None:
    """Enable TCP keep-alive with Linux-native socket options."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)

    # TCP_KEEPIDLE is always available on Linux
    if hasattr(socket, "TCP_KEEPIDLE"):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, idle)
    elif hasattr(socket, "TCP_KEEPALIVE"):
        # Fallback for non-standard kernels
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPALIVE, idle)

    if hasattr(socket, "TCP_KEEPINTVL"):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, intvl)
    if hasattr(socket, "TCP_KEEPCNT"):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, cnt)


# -------------------------------------------------------------------- #
#  Configuration                                                        #
# -------------------------------------------------------------------- #

base_dir = get_base_dir()
config_path = os.path.join(base_dir, "config.json")

with open(config_path, "r", encoding="utf-8") as f:
    config = json.load(f)

LISTEN_HOST: str = config["LISTEN_HOST"]
LISTEN_PORT: int = config["LISTEN_PORT"]
FAKE_SNI: bytes = config["FAKE_SNI"].encode()
CONNECT_IP: str = config["CONNECT_IP"]
CONNECT_PORT: int = config["CONNECT_PORT"]

INTERFACE_IPV4 = get_default_interface_ipv4(CONNECT_IP)
SNIFF_INTERFACE = get_interface_name_for_destination(CONNECT_IP)

DATA_MODE = "tls"
BYPASS_METHOD = "wrong_seq"

if not INTERFACE_IPV4:
    sys.exit("Could not detect default IPv4 interface address.")
if not SNIFF_INTERFACE:
    sys.exit("Could not detect network interface for packet sniffing.")
if os.geteuid() != 0:
    sys.exit("This program must be run as root (raw packet sniff/send requires root).")

# Raise file descriptor limit (default may be too low for many connections)
try:
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    new_limit = min(65536, hard)
    resource.setrlimit(resource.RLIMIT_NOFILE, (new_limit, hard))
except Exception:
    pass


# -------------------------------------------------------------------- #
#  Active connections                                                    #
# -------------------------------------------------------------------- #

fake_injective_connections: dict[tuple, FakeInjectiveConnection] = {}


def _safe_close(sock: socket.socket):
    """Close a socket, ignoring errors if already closed."""
    try:
        sock.close()
    except Exception:
        pass


# -------------------------------------------------------------------- #
#  Data relay                                                            #
# -------------------------------------------------------------------- #

async def relay_main_loop(
    sock_1: socket.socket,
    sock_2: socket.socket,
    peer_task: asyncio.Task,
    first_prefix_data: bytes,
):
    """Copy data from *sock_1* to *sock_2* until EOF or error.
    On termination, close both sockets and cancel the peer relay task."""
    try:
        loop = asyncio.get_running_loop()
        while True:
            try:
                data = await loop.sock_recv(sock_1, 65535)
                if not data:
                    raise ValueError("eof")
                if first_prefix_data:
                    data = first_prefix_data + data
                    first_prefix_data = b""
                await loop.sock_sendall(sock_2, data)
            except Exception:
                _safe_close(sock_1)
                _safe_close(sock_2)
                peer_task.cancel()
                return
    except Exception:
        traceback.print_exc()


# -------------------------------------------------------------------- #
#  Per-connection handler                                                #
# -------------------------------------------------------------------- #

async def handle(incoming_sock: socket.socket, incoming_remote_addr):
    """Handle a single incoming client connection:
    1. Build a fake ClientHello with the configured SNI.
    2. Open a TCP connection to the real server.
    3. Monitor the handshake and inject the fake packet.
    4. Relay data bidirectionally once injection succeeds.
    """
    del incoming_remote_addr
    try:
        loop = asyncio.get_running_loop()

        if DATA_MODE == "tls":
            fake_data = ClientHelloMaker.get_client_hello_with(
                os.urandom(32),
                os.urandom(32),
                FAKE_SNI,
                os.urandom(32),
            )
        else:
            sys.exit("impossible mode")

        outgoing_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        outgoing_sock.setblocking(False)
        outgoing_sock.bind((INTERFACE_IPV4, 0))
        set_tcp_keepalive(outgoing_sock)
        src_port = outgoing_sock.getsockname()[1]

        fake_injective_conn = FakeInjectiveConnection(
            outgoing_sock,
            INTERFACE_IPV4,
            CONNECT_IP,
            src_port,
            CONNECT_PORT,
            fake_data,
            BYPASS_METHOD,
            incoming_sock,
        )
        fake_injective_connections[fake_injective_conn.id] = fake_injective_conn

        try:
            await loop.sock_connect(outgoing_sock, (CONNECT_IP, CONNECT_PORT))
        except Exception:
            fake_injective_conn.monitor = False
            fake_injective_connections.pop(fake_injective_conn.id, None)
            outgoing_sock.close()
            incoming_sock.close()
            return

        if BYPASS_METHOD == "wrong_seq":
            try:
                await asyncio.wait_for(fake_injective_conn.t2a_event.wait(), 2)
                if fake_injective_conn.t2a_msg != "fake_data_ack_recv":
                    raise ValueError("unexpected state")
            except Exception:
                fake_injective_conn.monitor = False
                fake_injective_connections.pop(fake_injective_conn.id, None)
                outgoing_sock.close()
                incoming_sock.close()
                return
        else:
            sys.exit("unknown bypass method")

        fake_injective_conn.monitor = False
        fake_injective_connections.pop(fake_injective_conn.id, None)

        oti_task = asyncio.create_task(
            relay_main_loop(outgoing_sock, incoming_sock, asyncio.current_task(), b"")
        )
        await relay_main_loop(incoming_sock, outgoing_sock, oti_task, b"")

    except Exception:
        traceback.print_exc()
        # Gracefully close sockets instead of crashing the whole proxy
        try:
            incoming_sock.close()
        except Exception:
            pass
        try:
            outgoing_sock.close()
        except Exception:
            pass


# -------------------------------------------------------------------- #
#  Main accept loop                                                      #
# -------------------------------------------------------------------- #

async def main():
    """Bind the listening socket and accept connections forever."""
    mother_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    mother_sock.setblocking(False)
    mother_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    mother_sock.bind((LISTEN_HOST, LISTEN_PORT))
    set_tcp_keepalive(mother_sock)
    mother_sock.listen()

    loop = asyncio.get_running_loop()
    while True:
        incoming_sock, addr = await loop.sock_accept(mother_sock)
        incoming_sock.setblocking(False)
        set_tcp_keepalive(incoming_sock)
        asyncio.create_task(handle(incoming_sock, addr))


# -------------------------------------------------------------------- #
#  Entry point                                                           #
# -------------------------------------------------------------------- #

if __name__ == "__main__":
    bpf_filter = (
        f"tcp and host {INTERFACE_IPV4} "
        f"and host {CONNECT_IP} "
        f"and port {CONNECT_PORT}"
    )
    fake_tcp_injector = FakeTcpInjector(
        bpf_filter, SNIFF_INTERFACE, fake_injective_connections
    )
    threading.Thread(target=fake_tcp_injector.run, daemon=True).start()

    print("SNI-Spoofing Linux server mode")
    print(f"Listening on {LISTEN_HOST}:{LISTEN_PORT}")
    print(f"Forwarding to {CONNECT_IP}:{CONNECT_PORT}")
    print(f"Fake SNI: {FAKE_SNI.decode()}")
    print(f"Interface: {SNIFF_INTERFACE} ({INTERFACE_IPV4})")
    print(f"Bypass method: {BYPASS_METHOD}")

    asyncio.run(main())
