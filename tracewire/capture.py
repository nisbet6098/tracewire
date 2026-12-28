"""Packet capture: counts how much data each conversation uses. No Qt code in here.

Tracewire reads only the header of each packet (the addresses, the ports and the size). The contents of the
traffic are not looked at or saved, and nothing is sent anywhere. The counts live in memory and start again
from zero each time Tracewire starts.

Capture needs the Npcap driver, the Scapy library, and Tracewire running as administrator."""

import ctypes
import importlib.util
import os
import platform
import socket
import struct
import threading
import time

import psutil

MAX_FLOWS = 20000            # conversations remembered; the quietest are dropped first when there are more
OWN_REFRESH_SECONDS = 20     # how often to re-read this computer's own addresses
PACKET_SIZE = 65535
IDLE_HINT_SECONDS = 10       # after this long with no packets at all, the page suggests why

_VLAN_TYPES = (0x8100, 0x88A8)
_V6_SKIPPABLE = (0, 43, 60)  # hop-by-hop, routing and destination-options headers


# ---------- checks ----------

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


# ---------- reading packet headers ----------

def parse_frame(link, data):
    """Read the addresses and ports from one captured packet.

    link: the kind of network the packet came from, such as "Ether" (the usual Wi-Fi and cable) or "Raw".
    Returns (protocol, source, source port, destination, destination port), or None if it is not internet
    traffic or is too short to read. protocol is "TCP", "UDP", "ICMP" or "Other"."""
    size = len(data)
    offset = 0
    if link == "Ether":
        if size < 14:
            return None
        kind = (data[12] << 8) | data[13]
        offset = 14
        while kind in _VLAN_TYPES and size >= offset + 4:
            kind = (data[offset + 2] << 8) | data[offset + 3]
            offset += 4
        if kind == 0x0800:
            version = 4
        elif kind == 0x86DD:
            version = 6
        else:
            return None
    elif link.startswith("Loopback") or link in ("Raw", "IP", "IPv6", "RawIP"):
        offset = 4 if link.startswith("Loopback") else 0
        if size <= offset:
            return None
        version = data[offset] >> 4
        if version not in (4, 6):
            return None
    else:
        return None
    return _parse_v4(data, offset) if version == 4 else _parse_v6(data, offset)


def _finish(data, number, source, destination, ports_at):
    name = "TCP" if number == 6 else "UDP" if number == 17 else "ICMP" if number in (1, 58) else "Other"
    source_port = destination_port = 0
    if name in ("TCP", "UDP") and ports_at is not None and len(data) >= ports_at + 4:
        source_port, destination_port = struct.unpack_from("!HH", data, ports_at)
    return name, source, source_port, destination, destination_port


def _parse_v4(data, start):
    if len(data) < start + 20:
        return None
    header = (data[start] & 15) * 4
    if header < 20:
        return None
    source = socket.inet_ntoa(bytes(data[start + 12:start + 16]))
    destination = socket.inet_ntoa(bytes(data[start + 16:start + 20]))
    fragment = ((data[start + 6] & 0x1F) << 8) | data[start + 7]
    return _finish(data, data[start + 9], source, destination, start + header if fragment == 0 else None)


def _parse_v6(data, start):
    if len(data) < start + 40:
        return None
    source = socket.inet_ntop(socket.AF_INET6, bytes(data[start + 8:start + 24]))
    destination = socket.inet_ntop(socket.AF_INET6, bytes(data[start + 24:start + 40]))
    number = data[start + 6]
    at = start + 40
    for _ in range(6):
        if number in _V6_SKIPPABLE:
            if len(data) < at + 2:
                return None
            number, at = data[at], at + (data[at + 1] + 1) * 8
        elif number == 44:  # fragment header
            if len(data) < at + 8:
                return None
            first_piece = (((data[at + 2] << 8) | data[at + 3]) >> 3) == 0
            number, at = data[at], (at + 8 if first_piece else None)
            if at is None:
                break
        else:
            break
    return _finish(data, number, source, destination, at)


# ---------- the running totals ----------

class FlowStats:
    """Adds up bytes per conversation. A conversation is (protocol, port on this computer, other address,
    other port). Safe to use from the capture thread and the window at the same time."""

    def __init__(self):
        self._lock = threading.Lock()
        self.clear()

    def clear(self):
        with self._lock:
            self._flows = {}   # key -> [downloaded, uploaded, packets, last seen, program or None]
            self.packets = 0
            self.down = 0
            self.up = 0

    def add(self, protocol, local_port, remote, remote_port, length, upload):
        key = (protocol, local_port, remote, remote_port)
        now = time.monotonic()
        with self._lock:
            flow = self._flows.get(key)
            if flow is None:
                if len(self._flows) >= MAX_FLOWS:
                    self._evict()
                flow = self._flows[key] = [0, 0, 0, now, None]
            if upload:
                flow[1] += length
                self.up += length
            else:
                flow[0] += length
                self.down += length
            flow[2] += 1
            flow[3] = now
            self.packets += 1

    def _evict(self):
        quietest = sorted(self._flows, key=lambda key: self._flows[key][3])[: max(1, MAX_FLOWS // 10)]
        for key in quietest:
            del self._flows[key]

    def resolve(self, lookup):
        """Name the program behind every conversation that has no name yet. lookup(key) returns a name or None."""
        with self._lock:
            for key, flow in self._flows.items():
                if flow[4] is None:
                    flow[4] = lookup(key)

    def snapshot(self):
        """A copy that is safe to read slowly: ([(key, downloaded, uploaded, packets, program)], totals)."""
        with self._lock:
            flows = [(key, flow[0], flow[1], flow[2], flow[4]) for key, flow in self._flows.items()]
            return flows, {"packets": self.packets, "down": self.down, "up": self.up}


# ---------- the capture itself ----------

class CaptureController:
    """Starts and stops listening, and keeps the totals in self.stats.

    state is "stopped", "running" or "failed" (see self.error for why)."""

    def __init__(self):
        self.stats = FlowStats()
        self.state = "stopped"
        self.error = ""
        self.interface = ""
        self._started = 0.0
        self._stop = threading.Event()
        self._thread = None

    @property
    def running(self):
        return self.state == "running"

    def seconds_running(self):
        return time.monotonic() - self._started if self.running else 0.0

    def problem(self):
        """Why capture cannot work on this computer right now, or an empty string. Quick to call."""
        if platform.system() == "Windows":
            if not is_admin():
                return ("Packet capture needs administrator rights. Close Tracewire and start it again from a "
                        "terminal opened with 'Run as administrator'.")
            if not npcap_installed():
                return "Npcap is not installed. Install it from npcap.com (tick 'WinPcap API-compatible Mode')."
        elif not is_admin():
            return "Packet capture needs root rights on this system."
        if importlib.util.find_spec("scapy") is None:
            return "The Scapy library is not installed. Run: python -m pip install scapy"
        return ""

    def start(self):
        """Begin listening. Returns True if it started; otherwise see self.error."""
        if self.running:
            return True
        reason = self.problem()
        if reason:
            return self._fail(reason)
        try:
            from scapy.all import conf

            interface = conf.iface
            try:
                sock = conf.L2listen(iface=interface, promisc=False)  # only this computer's own traffic
            except TypeError:
                sock = conf.L2listen(iface=interface)
        except Exception as error:
            return self._fail("Capture could not start: %s" % error)
        self.interface = str(getattr(interface, "name", "") or interface)
        self.error = ""
        self.state = "running"
        self._started = time.monotonic()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, args=(sock, self._stop), name="packet-capture", daemon=True)
        self._thread.start()
        return True

    def stop(self):
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=1.0)
        if self.state == "running":
            self.state = "stopped"

    def resolve(self, lookup):
        self.stats.resolve(lookup)

    def _fail(self, message):
        self.state = "failed"
        self.error = message
        return False

    def _run(self, sock, stop):
        own = own_addresses()
        refresh_at = time.monotonic() + OWN_REFRESH_SECONDS
        add = self.stats.add
        try:
            while not stop.is_set():
                if time.monotonic() >= refresh_at:
                    own = own_addresses()
                    refresh_at = time.monotonic() + OWN_REFRESH_SECONDS
                kind, data = self._receive(sock)
                if data is None:
                    continue  # nothing arrived within the timeout
                parsed = parse_frame(kind, data)
                if parsed is None:
                    continue
                protocol, source, source_port, destination, destination_port = parsed
                from_here, to_here = source in own, destination in own
                if from_here == to_here:
                    continue  # between two of our own addresses, or not ours at all
                if from_here:
                    add(protocol, source_port, destination, destination_port, len(data), True)
                else:
                    add(protocol, destination_port, source, source_port, len(data), False)
        except Exception as error:
            if not stop.is_set():
                self._fail("Capture stopped unexpectedly: %s" % error)
        finally:
            try:
                sock.close()
            except Exception:
                pass

    @staticmethod
    def _receive(sock):
        """One packet as (link type name, raw bytes), or (None, None) if none arrived in time."""
        receive_raw = getattr(sock, "recv_raw", None)
        if receive_raw is not None:
            kind, data, _when = receive_raw(PACKET_SIZE)
            return (kind.__name__ if kind is not None else "Ether"), data
        packet = sock.recv(PACKET_SIZE)  # slower: Scapy reads the whole packet first
        return (type(packet).__name__, bytes(packet)) if packet is not None else (None, None)