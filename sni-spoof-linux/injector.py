import sys
from abc import ABC, abstractmethod

from scapy.all import AsyncSniffer


class TcpInjector(ABC):
    """Abstract base for a BPF-filtered packet sniffer that calls
    *inject()* on every captured packet.

    Uses Scapy's AsyncSniffer under the hood.
    """

    def __init__(self, bpf_filter: str, iface: str):
        self.bpf_filter = bpf_filter
        self.iface = iface

    @abstractmethod
    def inject(self, packet):
        sys.exit("Not implemented")

    def run(self):
        """Start sniffing (blocking).  Intended to be called from a
        daemon thread so it does not block the asyncio event loop."""
        sniffer = AsyncSniffer(
            iface=self.iface,
            filter=self.bpf_filter,
            prn=self.inject,
            store=False,
        )
        sniffer.start()
        sniffer.join()
