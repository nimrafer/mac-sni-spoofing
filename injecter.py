import sys
from abc import ABC, abstractmethod

from scapy.all import AsyncSniffer


class TcpInjector(ABC):
    def __init__(self, bpf_filter: str, iface: str):
        self.bpf_filter = bpf_filter
        self.iface = iface

    @abstractmethod
    def inject(self, packet):
        sys.exit("Not implemented")

    def run(self):
        sniffer = AsyncSniffer(iface=self.iface, filter=self.bpf_filter, prn=self.inject, store=False)
        sniffer.start()
        sniffer.join()
