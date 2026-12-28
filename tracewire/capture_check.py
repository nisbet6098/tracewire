r"""A five-second test of packet capture. It changes nothing and saves nothing.

Run it from an Administrator PowerShell, in the Tracewire folder:

    .\.venv\Scripts\python.exe -m tracewire.capture_check

If the default network adapter shows no packets, try every adapter in turn:

    .\.venv\Scripts\python.exe -m tracewire.capture_check --all
"""

import ctypes
import os
import platform
import sys
from collections import Counter

import psutil

SECONDS = 5
TRY_ALL_SECONDS = 3


def is_admin():
    """True if this program is running as Administrator (or root)."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:
        return hasattr(os, "geteuid") and os.geteuid() == 0


def npcap_installed():
    """True or False on Windows, None on other systems (where Npcap is not needed)."""
    if platform.system() != "Windows":
        return None
    system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    return any(os.path.exists(os.path.join(system32, *parts))
               for parts in (("Npcap", "wpcap.dll"), ("wpcap.dll",)))


def own_addresses():
    """Every address that belongs to this computer."""
    found = set()
    for addresses in psutil.net_if_addrs().values():
        for item in addresses:
            if item.address:
                found.add(item.address.split("%")[0])
    return found


class Tally:
    """Adds up what was captured: packets, bytes, direction, protocol and the other end."""

    def __init__(self, own):
        self.own = set(own)
        self.packets = 0
        self.total = 0
        self.down = 0
        self.up = 0
        self.by_protocol = Counter()
        self.by_remote = Counter()

    def add(self, length, protocol, source, destination):
        self.packets += 1
        self.total += length
        self.by_protocol[protocol] += length
        remote = None
        if source in self.own and destination not in self.own:
            self.up += length
            remote = destination
        elif destination in self.own and source not in self.own:
            self.down += length
            remote = source
        if remote:
            self.by_remote[remote] += length


def make_handler(tally):
    """The function scapy calls for every packet."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    def handle(packet):
        if packet.haslayer(IP):
            ip = packet[IP]
        elif packet.haslayer(IPv6):
            ip = packet[IPv6]
        else:
            tally.add(len(packet), "Other", "", "")
            return
        if packet.haslayer(TCP):
            protocol = "TCP"
        elif packet.haslayer(UDP):
            protocol = "UDP"
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
        else:
            protocol = "Other"
        tally.add(len(packet), protocol, ip.src, ip.dst)

    return handle


def listen(interface, seconds):
    from scapy.all import sniff

    tally = Tally(own_addresses())
    sniff(iface=interface, prn=make_handler(tally), store=False, timeout=seconds)
    return tally


def size(count):
    for unit in ("bytes", "KB", "MB", "GB"):
        if count < 1024 or unit == "GB":
            return "%d bytes" % count if unit == "bytes" else "%.1f %s" % (count, unit)
        count /= 1024


def show(tally):
    print("    packets:   %d" % tally.packets)
    print("    data:      %s  (download %s, upload %s)" % (size(tally.total), size(tally.down), size(tally.up)))
    if tally.by_protocol:
        print("    protocols: " + ", ".join("%s %s" % (name, size(count)) for name, count in tally.by_protocol.most_common()))
    for address, count in tally.by_remote.most_common(5):
        print("    busiest:   %-40s %s" % (address, size(count)))


def explain_failure(error):
    text = str(error).lower()
    print("    FAILED: %s: %s" % (type(error).__name__, error))
    if "winpcap" in text or "npcap" in text or "wpcap" in text or "libpcap" in text:
        print("    -> Npcap is probably missing or was installed without 'WinPcap API-compatible Mode'.")
    if "permission" in text or "access" in text or "denied" in text or "privilege" in text:
        print("    -> Open PowerShell with 'Run as administrator' and try again.")


def main():
    print("Tracewire capture check")
    print("-----------------------")
    print("Python %s on %s" % (platform.python_version(), platform.platform()))

    admin = is_admin()
    print("Administrator:  %s" % ("yes" if admin else "NO  (capture needs this: open PowerShell with 'Run as administrator')"))
    npcap = npcap_installed()
    if npcap is not None:
        print("Npcap found:    %s" % ("yes" if npcap else "NO  (install it from npcap.com, then run this again)"))

    try:
        import scapy
        from scapy.all import conf
    except ImportError as error:
        print("Scapy:          NOT INSTALLED (%s)" % error)
        print("                Run:  .\\.venv\\Scripts\\python.exe -m pip install scapy")
        return 1
    except Exception as error:  # a version of scapy that does not work with this Python
        print("Scapy:          installed, but it failed to load")
        explain_failure(error)
        return 1
    print("Scapy:          %s" % getattr(scapy, "__version__", "installed"))

    print("\nNetwork adapters seen by Scapy:")
    interfaces = []
    try:
        for item in conf.ifaces.values():
            name = getattr(item, "name", "?")
            description = getattr(item, "description", "") or ""
            address = getattr(item, "ip", "") or ""
            interfaces.append(item)
            print("    %-28s %-16s %s" % (name[:28], address, description[:50]))
    except Exception as error:
        explain_failure(error)

    if "--all" in sys.argv:
        print("\nListening on each adapter that has an address, %d seconds each. Use the internet meanwhile." % TRY_ALL_SECONDS)
        for item in interfaces:
            if not getattr(item, "ip", ""):
                continue
            print("\n  %s" % getattr(item, "name", "?"))
            try:
                show(listen(item, TRY_ALL_SECONDS))
            except Exception as error:
                explain_failure(error)
        return 0

    print("\nListening on the default adapter (%s) for %d seconds." % (getattr(conf.iface, "name", conf.iface), SECONDS))
    print("Open a web page or play a video now so there is something to see...")
    try:
        tally = listen(conf.iface, SECONDS)
    except Exception as error:
        explain_failure(error)
        return 1
    show(tally)
    if tally.packets:
        print("\nRESULT: capture works.")
        return 0
    print("\nRESULT: no packets were seen. Run again with --all to try each adapter.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
