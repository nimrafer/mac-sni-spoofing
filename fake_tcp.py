import asyncio
import random
import socket
import sys
import threading
import time

from scapy.all import IP, TCP, Raw, send

from injecter import TcpInjector
from monitor_connection import MonitorConnection


class FakeInjectiveConnection(MonitorConnection):
    def __init__(self, sock: socket.socket, src_ip, dst_ip, src_port, dst_port, fake_data: bytes, bypass_method: str, peer_sock: socket.socket):
        super().__init__(sock, src_ip, dst_ip, src_port, dst_port)
        self.fake_data = fake_data
        self.sch_fake_sent = False
        self.fake_sent = False
        self.t2a_event = asyncio.Event()
        self.t2a_msg = ""
        self.bypass_method = bypass_method
        self.peer_sock = peer_sock
        self.running_loop = asyncio.get_running_loop()


class FakeTcpInjector(TcpInjector):
    def __init__(self, bpf_filter: str, iface: str, connections: dict[tuple, FakeInjectiveConnection]):
        super().__init__(bpf_filter, iface)
        self.connections = connections

    def fake_send_thread(self, observed_ack_pkt, connection: FakeInjectiveConnection):
        time.sleep(0.001)
        with connection.thread_lock:
            if not connection.monitor:
                return

            if connection.bypass_method != "wrong_seq":
                sys.exit("not implemented method")

            spoofed = (
                IP(src=connection.src_ip, dst=connection.dst_ip, id=random.randint(0, 65535))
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

    def on_unexpected_packet(self, connection: FakeInjectiveConnection, info_m: str):
        print(info_m)
        connection.sock.close()
        connection.peer_sock.close()
        connection.monitor = False
        connection.t2a_msg = "unexpected_close"
        connection.running_loop.call_soon_threadsafe(connection.t2a_event.set)

    @staticmethod
    def _is_syn(tcp) -> bool:
        return bool(tcp.flags & 0x02) and not bool(tcp.flags & 0x10) and not bool(tcp.flags & 0x04) and not bool(tcp.flags & 0x01)

    @staticmethod
    def _is_syn_ack(tcp) -> bool:
        return bool(tcp.flags & 0x02) and bool(tcp.flags & 0x10) and not bool(tcp.flags & 0x04) and not bool(tcp.flags & 0x01)

    @staticmethod
    def _is_ack_only(tcp, payload_len: int) -> bool:
        return bool(tcp.flags & 0x10) and not bool(tcp.flags & 0x02) and not bool(tcp.flags & 0x04) and not bool(tcp.flags & 0x01) and payload_len == 0

    def on_inbound_packet(self, packet, connection: FakeInjectiveConnection):
        tcp = packet[TCP]
        payload_len = len(tcp.payload)

        if connection.syn_seq == -1:
            self.on_unexpected_packet(connection, "unexpected inbound packet, no syn sent")
            return

        if self._is_syn_ack(tcp) and payload_len == 0:
            seq_num = tcp.seq
            ack_num = tcp.ack
            if connection.syn_ack_seq != -1 and connection.syn_ack_seq != seq_num:
                self.on_unexpected_packet(connection, f"unexpected inbound syn-ack packet, seq change {seq_num} {connection.syn_ack_seq}")
                return
            if ack_num != ((connection.syn_seq + 1) & 0xFFFFFFFF):
                self.on_unexpected_packet(connection, f"unexpected inbound syn-ack packet, ack not matched {ack_num} {connection.syn_seq}")
                return
            connection.syn_ack_seq = seq_num
            return

        if self._is_ack_only(tcp, payload_len) and connection.fake_sent:
            seq_num = tcp.seq
            ack_num = tcp.ack
            if connection.syn_ack_seq == -1 or ((connection.syn_ack_seq + 1) & 0xFFFFFFFF) != seq_num:
                self.on_unexpected_packet(connection, f"unexpected inbound ack packet, seq not matched {seq_num} {connection.syn_ack_seq}")
                return
            if ack_num != ((connection.syn_seq + 1) & 0xFFFFFFFF):
                self.on_unexpected_packet(connection, f"unexpected inbound ack packet, ack not matched {ack_num} {connection.syn_seq}")
                return

            connection.monitor = False
            connection.t2a_msg = "fake_data_ack_recv"
            connection.running_loop.call_soon_threadsafe(connection.t2a_event.set)
            return

        # Ignore other inbound packets to avoid false close on noisy networks.
        return

    def on_outbound_packet(self, packet, connection: FakeInjectiveConnection):
        tcp = packet[TCP]
        payload_len = len(tcp.payload)

        if connection.sch_fake_sent:
            return

        if self._is_syn(tcp) and payload_len == 0:
            seq_num = tcp.seq
            ack_num = tcp.ack
            if ack_num != 0:
                self.on_unexpected_packet(connection, "unexpected outbound syn packet, ack is not zero")
                return
            if connection.syn_seq != -1 and connection.syn_seq != seq_num:
                self.on_unexpected_packet(connection, f"unexpected outbound syn packet, seq not matched {seq_num} {connection.syn_seq}")
                return
            connection.syn_seq = seq_num
            return

        if self._is_ack_only(tcp, payload_len):
            seq_num = tcp.seq
            ack_num = tcp.ack
            if connection.syn_seq == -1 or ((connection.syn_seq + 1) & 0xFFFFFFFF) != seq_num:
                self.on_unexpected_packet(connection, f"unexpected outbound ack packet, seq not matched {seq_num} {connection.syn_seq}")
                return
            if connection.syn_ack_seq == -1 or ack_num != ((connection.syn_ack_seq + 1) & 0xFFFFFFFF):
                self.on_unexpected_packet(connection, f"unexpected outbound ack packet, ack not matched {ack_num} {connection.syn_ack_seq}")
                return

            connection.sch_fake_sent = True
            threading.Thread(target=self.fake_send_thread, args=(packet, connection), daemon=True).start()
            return

    def inject(self, packet):
        if IP not in packet or TCP not in packet:
            return

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

        c_id_out = (src_ip, src_port, dst_ip, dst_port)
        connection = self.connections.get(c_id_out)
        if connection is not None:
            with connection.thread_lock:
                if connection.monitor:
                    self.on_outbound_packet(packet, connection)
            return

        c_id_in = (dst_ip, dst_port, src_ip, src_port)
        connection = self.connections.get(c_id_in)
        if connection is not None:
            with connection.thread_lock:
                if connection.monitor:
                    self.on_inbound_packet(packet, connection)
