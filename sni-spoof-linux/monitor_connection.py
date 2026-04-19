import socket
import threading


class MonitorConnection:
    """Tracks the TCP handshake state of a single outbound connection.

    Attributes:
        monitor:      Whether the sniffer should still handle packets for
                      this connection.
        syn_seq:      Sequence number seen in the outbound SYN (-1 = not yet).
        syn_ack_seq:  Sequence number seen in the inbound SYN-ACK (-1 = not yet).
        src_ip / dst_ip / src_port / dst_port:
                      The 4-tuple that identifies the connection.
        id:           Convenience tuple used as a dict key.
        thread_lock:  Serialises access from the sniffer thread and the
                      asyncio thread.
        sock:         The outgoing *real* socket for this flow.
    """

    def __init__(
        self,
        sock: socket.socket,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
    ):
        self.monitor: bool = True
        self.syn_seq: int = -1
        self.syn_ack_seq: int = -1
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.id: tuple = (self.src_ip, self.src_port, self.dst_ip, self.dst_port)
        self.thread_lock = threading.Lock()
        self.sock = sock
