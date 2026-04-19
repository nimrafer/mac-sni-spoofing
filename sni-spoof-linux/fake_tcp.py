import asyncio
import random
import socket
import sys
import threading
import time

from scapy.all import IP, TCP, Raw, send

from injector import TcpInjector
from monitor_connection import MonitorConnection


class FakeInjectiveConnection(MonitorConnection):
    """Extends *MonitorConnection* with everything needed to inject a
    fake ClientHello during the TCP handshake.

    Attributes:
        fake_data:      The fully-built fake TLS ClientHello bytes.
        sch_fake_sent:  True once we have *scheduled* the fake-send thread.
        fake_sent:      True once the spoofed packet has actually been sent.
        t2a_event:      asyncio.Event used to signal the main coroutine
                        from the sniffer thread.
        t2a_msg:        Status string set before signalling the event.
        bypass_method:  Only ``"wrong_seq"`` is implemented.
        peer_sock:      The *incoming* client socket (so we can close it
                        on unexpected errors).
        running_loop:   Reference to the asyncio event loop for
                        thread-safe signalling.
    """

    def __init__(
        self,
        sock: socket.socket,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        fake_data: bytes,
        bypass_method: str,
        peer_sock: socket.socket,
    ):
        super().__init__(sock, src_ip, dst_ip, src_port, dst_port)
        self.fake_data = fake_data
        self.sch_fake_sent: bool = False
        self.fake_sent: bool = False
        self.t2a_event: asyncio.Event = asyncio.Event()
        self.t2a_msg: str = ""
        self.bypass_method = bypass_method
        self.peer_sock = peer_sock
        self.running_loop = asyncio.get_running_loop()


class FakeTcpInjector(TcpInjector):
    """Sniffs TCP packets that match the BPF filter and, at the right
    moment during the 3-way handshake, injects a spoofed ClientHello
    with a deliberately wrong sequence number (``wrong_seq`` method).

    The DPI middlebox sees the allowed SNI and lets the connection
    through; the real server ignores the packet because the seq is
    outside the receive window.
    """

    def __init__(
        self,
        bpf_filter: str,
        iface: str,
        connections: dict[tuple, FakeInjectiveConnection],
    ):
        super().__init__(bpf_filter, iface)
        self.connections = connections

    # ------------------------------------------------------------------ #
    #  Fake-packet sender (runs in a short-lived thread)                  #
    # ------------------------------------------------------------------ #

    def fake_send_thread(
        self,
        observed_ack_pkt,
        connection: FakeInjectiveConnection,
    ):
        """Send the spoofed ClientHello just after the 3-way handshake
        completes.  A tiny sleep lets the kernel finish its own ACK
        processing first."""
        time.sleep(0.001)
        with connection.thread_lock:
            if not connection.monitor:
                return

            if connection.bypass_method != "wrong_seq":
                sys.exit("not implemented method")

            spoofed = (
                IP(
                    src=connection.src_ip,
                    dst=connection.dst_ip,
                    id=random.randint(0, 65535),
                )
                / TCP(
                    sport=connection.src_port,
                    dport=connection.dst_port,
                    flags="PA",
                    seq=(connection.syn_seq + 1 - len(connection.fake_data)) & 0xFFFFFFFF,
                    ack=observed_ack_pkt[TCP].ack,
                )
                / Raw(load=connection.fake_data)
            )
            connection.fake_sent = True
            send(spoofed, iface=self.iface, verbose=False)

    # ------------------------------------------------------------------ #
    #  Helpers                                                            #
    # ------------------------------------------------------------------ #

    def on_unexpected_packet(
        self,
        connection: FakeInjectiveConnection,
        info_m: str,
    ):
        """Handle a packet that does not match the expected handshake
        flow — close both sockets and signal the asyncio side."""
        print(info_m)
        connection.sock.close()
        connection.peer_sock.close()
        connection.monitor = False
        connection.t2a_msg = "unexpected_close"
        connection.running_loop.call_soon_threadsafe(connection.t2a_event.set)

    @staticmethod
    def _is_syn(tcp) -> bool:
        return (
            bool(tcp.flags & 0x02)
            and not bool(tcp.flags & 0x10)
            and not bool(tcp.flags & 0x04)
            and not bool(tcp.flags & 0x01)
        )

    @staticmethod
    def _is_syn_ack(tcp) -> bool:
        return (
            bool(tcp.flags & 0x02)
            and bool(tcp.flags & 0x10)
            and not bool(tcp.flags & 0x04)
            and not bool(tcp.flags & 0x01)
        )

    @staticmethod
    def _is_ack_only(tcp, payload_len: int) -> bool:
        return (
            bool(tcp.flags & 0x10)
            and not bool(tcp.flags & 0x02)
            and not bool(tcp.flags & 0x04)
            and not bool(tcp.flags & 0x01)
            and payload_len == 0
        )

    # ------------------------------------------------------------------ #
    #  Packet handlers                                                    #
    # ------------------------------------------------------------------ #

    def on_inbound_packet(self, packet, connection: FakeInjectiveConnection):
        """Process a packet coming *from* the remote server."""
        tcp = packet[TCP]
        payload_len = len(tcp.payload)

        if connection.syn_seq == -1:
            self.on_unexpected_packet(
                connection, "unexpected inbound packet, no syn sent"
            )
            return

        # SYN-ACK from server
        if self._is_syn_ack(tcp) and payload_len == 0:
            seq_num = tcp.seq
            ack_num = tcp.ack
            if connection.syn_ack_seq != -1 and connection.syn_ack_seq != seq_num:
                self.on_unexpected_packet(
                    connection,
                    f"unexpected inbound syn-ack packet, seq change {seq_num} {connection.syn_ack_seq}",
                )
                return
            if ack_num != ((connection.syn_seq + 1) & 0xFFFFFFFF):
                self.on_unexpected_packet(
                    connection,
                    f"unexpected inbound syn-ack packet, ack not matched {ack_num} {connection.syn_seq}",
                )
                return
            connection.syn_ack_seq = seq_num
            return

        # ACK of the fake data from server
        if self._is_ack_only(tcp, payload_len) and connection.fake_sent:
            seq_num = tcp.seq
            ack_num = tcp.ack
            if connection.syn_ack_seq == -1 or (
                (connection.syn_ack_seq + 1) & 0xFFFFFFFF
            ) != seq_num:
                self.on_unexpected_packet(
                    connection,
                    f"unexpected inbound ack packet, seq not matched {seq_num} {connection.syn_ack_seq}",
                )
                return
            if ack_num != ((connection.syn_seq + 1) & 0xFFFFFFFF):
                self.on_unexpected_packet(
                    connection,
                    f"unexpected inbound ack packet, ack not matched {ack_num} {connection.syn_seq}",
                )
                return

            connection.monitor = False
            connection.t2a_msg = "fake_data_ack_recv"
            connection.running_loop.call_soon_threadsafe(connection.t2a_event.set)
            return

        # Ignore other inbound packets to avoid false close on noisy networks.
        return

    def on_outbound_packet(self, packet, connection: FakeInjectiveConnection):
        """Process a packet going *to* the remote server."""
        tcp = packet[TCP]
        payload_len = len(tcp.payload)

        if connection.sch_fake_sent:
            return

        # Outbound SYN
        if self._is_syn(tcp) and payload_len == 0:
            seq_num = tcp.seq
            ack_num = tcp.ack
            if ack_num != 0:
                self.on_unexpected_packet(
                    connection,
                    "unexpected outbound syn packet, ack is not zero",
                )
                return
            if connection.syn_seq != -1 and connection.syn_seq != seq_num:
                self.on_unexpected_packet(
                    connection,
                    f"unexpected outbound syn packet, seq not matched {seq_num} {connection.syn_seq}",
                )
                return
            connection.syn_seq = seq_num
            return

        # Outbound ACK (handshake complete) -> schedule fake-send
        if self._is_ack_only(tcp, payload_len):
            seq_num = tcp.seq
            ack_num = tcp.ack
            if connection.syn_seq == -1 or (
                (connection.syn_seq + 1) & 0xFFFFFFFF
            ) != seq_num:
                self.on_unexpected_packet(
                    connection,
                    f"unexpected outbound ack packet, seq not matched {seq_num} {connection.syn_seq}",
                )
                return
            if connection.syn_ack_seq == -1 or ack_num != (
                (connection.syn_ack_seq + 1) & 0xFFFFFFFF
            ):
                self.on_unexpected_packet(
                    connection,
                    f"unexpected outbound ack packet, ack not matched {ack_num} {connection.syn_ack_seq}",
                )
                return

            connection.sch_fake_sent = True
            threading.Thread(
                target=self.fake_send_thread,
                args=(packet, connection),
                daemon=True,
            ).start()
            return

    # ------------------------------------------------------------------ #
    #  Main sniffer callback                                              #
    # ------------------------------------------------------------------ #

    def inject(self, packet):
        """Called by Scapy for every captured packet.  Dispatches to
        *on_outbound_packet* or *on_inbound_packet* based on the
        4-tuple direction."""
        if IP not in packet or TCP not in packet:
            return

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

        # Check outbound direction first
        c_id_out = (src_ip, src_port, dst_ip, dst_port)
        connection = self.connections.get(c_id_out)
        if connection is not None:
            with connection.thread_lock:
                if connection.monitor:
                    self.on_outbound_packet(packet, connection)
            return

        # Check inbound direction
        c_id_in = (dst_ip, dst_port, src_ip, src_port)
        connection = self.connections.get(c_id_in)
        if connection is not None:
            with connection.thread_lock:
                if connection.monitor:
                    self.on_inbound_packet(packet, connection)
