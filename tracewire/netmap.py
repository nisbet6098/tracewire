"""Finds the devices on your network and the routers between you and the internet. No Qt code in here.

It uses tools Windows already has (ping, arp, tracert and route), so it needs no administrator rights.
It only asks your own network "who is there?". The one thing that goes beyond your network is a short
trace towards the public address 1.1.1.1, which shows which routers your traffic passes through."""

import ipaddress
import queue
import re
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime

import psutil

IS_WINDOWS = sys.platform.startswith("win")
TRACE_TARGET = "1.1.1.1"   # a public address, used only to see the routers on the way to the internet
MAX_HOPS = 5               # how many routers the trace looks at
PING_WORKERS = 64          # addresses checked at the same time
PING_BUDGET = 25           # seconds the sweep may take at most
NAME_BUDGET = 6            # seconds we wait for device names
TRACE_BUDGET = 25          # seconds we wait for the trace

KIND_LABELS = {
    "internet": "The internet",
    "this": "This computer",
    "router": "Router",
    "upstream": "Upstream router",
    "isp": "Internet provider network",
    "network": "Network device (router, switch or access point)",
    "computer": "Computer",
    "phone": "Phone or tablet",
    "smart": "Smart or media device",
    "device": "Device",
}

# The first six digits of a device's MAC address say who made its network chip. This is a small list of
# well-known makers, so many devices will show no maker. Private (randomised) addresses never match.
VENDORS = {
    "000569": "VMware", "000c29": "VMware", "005056": "VMware",
    "080027": "VirtualBox", "00155d": "Microsoft Hyper-V", "525400": "QEMU / KVM",
    "b827eb": "Raspberry Pi", "dca632": "Raspberry Pi", "e45f01": "Raspberry Pi", "d83add": "Raspberry Pi",
    "000393": "Apple", "000a27": "Apple", "000a95": "Apple", "001124": "Apple", "001451": "Apple",
    "3c0754": "Apple", "f01898": "Apple",
    "3c5ab4": "Google", "f4f5d8": "Google", "546009": "Google",
    "74c246": "Amazon", "fc65de": "Amazon", "44650d": "Amazon", "f0272d": "Amazon",
    "50c7bf": "TP-Link", "14cc20": "TP-Link", "ec086b": "TP-Link", "98dac4": "TP-Link",
    "18d6c7": "TP-Link", "f4f26d": "TP-Link", "30de4b": "TP-Link", "60e327": "TP-Link",
    "24a43c": "Ubiquiti", "fcecda": "Ubiquiti", "788a20": "Ubiquiti", "802aa8": "Ubiquiti", "b4fbe4": "Ubiquiti",
    "00095b": "Netgear", "001b2f": "Netgear",
    "001b21": "Intel", "3c970e": "Intel", "7c5cf8": "Intel",
    "0007ab": "Samsung", "001247": "Samsung",
    "00125a": "Microsoft", "7ced8d": "Microsoft",
    "240ac4": "Espressif (smart device chip)", "30aea4": "Espressif (smart device chip)",
    "84f3eb": "Espressif (smart device chip)", "bcddc2": "Espressif (smart device chip)",
    "a4cf12": "Espressif (smart device chip)", "ecfabc": "Espressif (smart device chip)",
}

_NETWORK_MAKERS = ("TP-Link", "Ubiquiti", "Netgear")
_SMART_MAKERS = ("Amazon", "Google", "Espressif (smart device chip)")
_COMPUTER_MAKERS = ("Raspberry Pi", "VMware", "VirtualBox", "Microsoft Hyper-V", "QEMU / KVM", "Intel")
_PHONE_NAME = re.compile(r"iphone|ipad|galaxy|android|pixel|oneplus|redmi|huawei|\bsm-", re.I)
_COMPUTER_NAME = re.compile(r"desktop|laptop|macbook|imac|thinkpad|surface|-pc\b|\bpc\b|workstation", re.I)
_SMART_NAME = re.compile(r"echo|alexa|chromecast|roku|firetv|fire-tv|tv\b|printer|camera|hue|nest|sonos|playstation|xbox", re.I)


# ---------------------------------------------------------------------------------------------
# Small helpers

def normalise_mac(text):
    """'AA-BB-CC-DD-EE-FF' -> 'aa:bb:cc:dd:ee:ff'. Returns '' if it is not a MAC address."""
    pairs = re.findall(r"[0-9a-fA-F]{2}", text or "")
    return ":".join(pair.lower() for pair in pairs) if len(pairs) == 6 else ""


def vendor_of(mac):
    return VENDORS.get((mac or "").replace(":", "")[:6], "")


def is_private_mac(mac):
    """Phones, tablets and many laptops use a made-up address per network, to stop them being tracked.
    You can tell because the second digit of the first pair is 2, 6, A or E."""
    if not mac:
        return False
    return bool(int(mac[:2], 16) & 0x02)


def is_inside(address):
    """True for addresses that belong to a home or office network, not the public internet."""
    try:
        value = ipaddress.ip_address(address)
    except ValueError:
        return False
    return value.is_private or value in ipaddress.ip_network("100.64.0.0/10")


def ip_sort_key(address):
    try:
        return int(ipaddress.ip_address(address))
    except ValueError:
        return 0


def guess_kind(name, vendor, mac):
    """A guess at what the device is, from its name and who made its network chip."""
    if name and _PHONE_NAME.search(name):
        return "phone"
    if name and _COMPUTER_NAME.search(name):
        return "computer"
    if name and _SMART_NAME.search(name):
        return "smart"
    if vendor in _NETWORK_MAKERS:
        return "network"
    if vendor in _SMART_MAKERS:
        return "smart"
    if vendor in _COMPUTER_MAKERS:
        return "computer"
    return "device"


# ---------------------------------------------------------------------------------------------
# Reading what Windows (or Linux, for testing) tells us

def run_command(args, timeout=20):
    flags = 0x08000000 if IS_WINDOWS else 0  # CREATE_NO_WINDOW: no black console box flashing up
    try:
        done = subprocess.run(args, capture_output=True, text=True, errors="replace",
                              timeout=timeout, creationflags=flags)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout or ""


def local_address():
    """The address this computer uses to reach the internet. Nothing is sent: connecting a UDP socket
    only makes the system choose the route."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((TRACE_TARGET, 80))
        return sock.getsockname()[0]
    except OSError:
        return ""
    finally:
        sock.close()


def local_info():
    """Address, subnet mask, MAC and adapter name for this computer, or None if it is offline."""
    address = local_address()
    if not address or address.startswith("169.254.") or address.startswith("127."):
        return None
    info = {"ip": address, "mask": "255.255.255.0", "mac": "", "interface": "", "name": socket.gethostname()}
    for name, entries in psutil.net_if_addrs().items():
        found = [entry for entry in entries if entry.family == socket.AF_INET and entry.address == address]
        if not found:
            continue
        info["interface"] = name
        info["mask"] = found[0].netmask or info["mask"]
        for entry in entries:
            if entry.family == psutil.AF_LINK:
                info["mac"] = normalise_mac(entry.address)
        break
    return info


_ROUTE_ROW = re.compile(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)")


def parse_route_print(text, local_ip):
    """The default gateway from Windows 'route print'. Prefers the route that belongs to local_ip."""
    best = None
    for line in text.splitlines():
        match = _ROUTE_ROW.match(line)
        if not match:
            continue
        gateway, interface, metric = match.group(1), match.group(2), int(match.group(3))
        rank = (0 if interface == local_ip else 1, metric)
        if best is None or rank < best[0]:
            best = (rank, gateway)
    return best[1] if best else ""


def parse_ip_route(text, local_ip):
    """The default gateway from Linux 'ip route show default'."""
    first = ""
    for line in text.splitlines():
        match = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", line)
        if not match:
            continue
        if local_ip and local_ip in line:
            return match.group(1)
        first = first or match.group(1)
    return first


def find_gateway(local_ip):
    if IS_WINDOWS:
        return parse_route_print(run_command(["route", "print", "-4", "0.0.0.0"]), local_ip)
    return parse_ip_route(run_command(["ip", "route", "show", "default"]), local_ip)


_ARP_SECTION = re.compile(r"^\s*Interface:\s*(\d+\.\d+\.\d+\.\d+)")
_ARP_ROW = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+(\w+)")
_NEIGH_ROW = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+.*?lladdr\s+([0-9a-fA-F:]{17})\s+(\w+)")


def parse_arp(text, local_ip):
    """Windows 'arp -a' -> [(ip, mac)] for the adapter that has local_ip."""
    found = []
    in_section = True
    for line in text.splitlines():
        section = _ARP_SECTION.match(line)
        if section:
            in_section = section.group(1) == local_ip
            continue
        if not in_section:
            continue
        row = _ARP_ROW.match(line)
        if row and row.group(3).lower() in ("dynamic", "static"):
            found.append((row.group(1), normalise_mac(row.group(2))))
    return found


def parse_ip_neigh(text):
    """Linux 'ip neigh' -> [(ip, mac)]."""
    found = []
    for line in text.splitlines():
        row = _NEIGH_ROW.match(line.strip())
        if row and row.group(3).upper() not in ("FAILED", "INCOMPLETE"):
            found.append((row.group(1), normalise_mac(row.group(2))))
    return found


def read_neighbours(info, network):
    """Devices this computer has recently talked to on the local network: {ip: mac}."""
    if IS_WINDOWS:
        entries = parse_arp(run_command(["arp", "-a"]), info["ip"])
    else:
        entries = parse_ip_neigh(run_command(["ip", "neigh"]))
    devices = {}
    for address, mac in entries:
        try:
            inside = ipaddress.ip_address(address) in network
        except ValueError:
            continue
        if not inside or address == info["ip"] or address == str(network.broadcast_address):
            continue
        if not mac or mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("01:00:5e"):
            continue
        devices[address] = mac
    return devices


_TRACE_ROW = re.compile(r"^\s*(\d+)\s+(.*)$")


def parse_trace(text):
    """'tracert -d' (or 'traceroute -n') output -> [(hop number, address or '')]."""
    hops = []
    for line in text.splitlines():
        row = _TRACE_ROW.match(line)
        if not row:
            continue
        addresses = re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", row.group(2))
        hops.append((int(row.group(1)), addresses[-1] if addresses else ""))
    return hops


def build_path(hops, gateway):
    """Splits a trace into the routers inside your network and the first address on the internet.
    Returns (routers, internet_ip). routers[0] is your gateway."""
    routers = []
    internet_ip = ""
    for _number, address in hops:
        if not address:
            continue
        if is_inside(address):
            routers.append(address)
        else:
            internet_ip = address
            break
    if gateway and gateway not in routers:
        routers.insert(0, gateway)
    if routers and not gateway:
        gateway = routers[0]
    return routers, internet_ip


def trace():
    if IS_WINDOWS:
        return run_command(["tracert", "-d", "-h", str(MAX_HOPS), "-w", "700", TRACE_TARGET], timeout=40)
    return run_command(["traceroute", "-n", "-m", str(MAX_HOPS), "-w", "1", TRACE_TARGET], timeout=40)


def ping_once(address):
    if IS_WINDOWS:
        run_command(["ping", "-n", "1", "-w", "500", address], timeout=4)
    else:
        run_command(["ping", "-c", "1", "-W", "1", address], timeout=4)
    return True


def resolve_name(address):
    """The name a device gives itself on your network (from your router), or ''."""
    try:
        name = socket.gethostbyaddr(address)[0]
    except (OSError, UnicodeError):
        return ""
    name = name.split(".")[0] if not re.fullmatch(r"[\d.]+", name) else ""
    return name


def run_parallel(function, items, workers, budget):
    """Runs function(item) for every item on many threads, waiting at most `budget` seconds.
    Returns {item: result} for the ones that finished."""
    items = list(items)
    if not items:
        return {}
    pending = queue.Queue()
    for item in items:
        pending.put(item)
    results = {}
    stop = threading.Event()

    def work():
        while not stop.is_set():
            try:
                item = pending.get_nowait()
            except queue.Empty:
                return
            try:
                results[item] = function(item)
            except Exception:
                pass

    threads = [threading.Thread(target=work, daemon=True) for _ in range(min(workers, len(items)))]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + budget
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    stop.set()
    return dict(list(results.items()))


def sweep_targets(info):
    """(network, addresses to check). Networks bigger than a /24 are cut down to the /24 around you,
    so a scan never takes long."""
    try:
        network = ipaddress.ip_network("%s/%s" % (info["ip"], info["mask"]), strict=False)
    except ValueError:
        network = ipaddress.ip_network(info["ip"] + "/24", strict=False)
    if network.prefixlen < 24:
        network = ipaddress.ip_network(info["ip"] + "/24", strict=False)
    addresses = [str(host) for host in network.hosts() if str(host) != info["ip"]]
    return network, addresses


# ---------------------------------------------------------------------------------------------
# Putting it together

def make_device(address, mac, name, gateway):
    vendor = vendor_of(mac)
    is_gateway = address == gateway
    return {
        "key": mac or "ip:" + address,
        "ip": address,
        "mac": mac,
        "name": name,
        "vendor": vendor,
        "private_mac": is_private_mac(mac),
        "kind": "router" if is_gateway else guess_kind(name, vendor, mac),
        "is_gateway": is_gateway,
        "is_this": False,
    }


def mark_provider(upstream):
    """Flags the router furthest from you as probably your internet provider's own equipment.

    Providers often use private addresses inside their network too. If your traffic passes through two or
    more private routers after your own, the last one is most likely theirs. This is a guess, so the page
    says so, and you can give it your own name."""
    for hop in upstream:
        hop["isp"] = False
    if len(upstream) >= 2:
        upstream[-1]["isp"] = True
    return upstream


def discover(progress=None):
    """Scans the network. Takes about 5 to 20 seconds. `progress` gets short status messages.
    Returns a dict; on failure it holds only {"error": message}."""
    say = progress or (lambda text: None)

    info = local_info()
    if info is None:
        return {"error": "No network connection was found. Connect to Wi-Fi or Ethernet and scan again."}

    say("Finding your router")
    gateway = find_gateway(info["ip"])
    network, targets = sweep_targets(info)

    # The trace takes a while because routers are slow to answer, so it runs alongside the sweep.
    trace_output = {}
    tracer = threading.Thread(target=lambda: trace_output.update(text=trace()), daemon=True)
    tracer.start()

    say("Checking %d addresses on %s" % (len(targets), network))
    run_parallel(ping_once, targets, PING_WORKERS, PING_BUDGET)

    say("Reading the list of devices")
    neighbours = read_neighbours(info, network)

    say("Working out the route to the internet")
    tracer.join(TRACE_BUDGET)
    routers, internet_ip = build_path(parse_trace(trace_output.get("text", "")), gateway)
    if routers and not gateway:
        gateway = routers[0]

    say("Finding device names")
    to_name = set(neighbours) | set(routers)
    names = run_parallel(resolve_name, to_name, 32, NAME_BUDGET)

    devices = []
    for address, mac in neighbours.items():
        devices.append(make_device(address, mac, names.get(address, ""), gateway))
    if gateway and gateway not in neighbours and routers:
        devices.append(make_device(gateway, "", names.get(gateway, ""), gateway))

    this = {
        "key": info["mac"] or "ip:" + info["ip"],
        "ip": info["ip"], "mac": info["mac"], "name": info["name"],
        "vendor": vendor_of(info["mac"]), "private_mac": is_private_mac(info["mac"]),
        "kind": "computer", "is_gateway": False, "is_this": True,
    }
    devices = [device for device in devices if device["ip"] != info["ip"]]
    devices.append(this)

    upstream = mark_provider([{"ip": address, "name": names.get(address, "")}
                              for address in routers if address != gateway])
    return {
        "error": "",
        "network": str(network),
        "local_ip": info["ip"],
        "interface": info["interface"],
        "gateway": gateway,
        "upstream": upstream,
        "internet_ip": internet_ip,
        "devices": devices,
    }


def merge_devices(known, found, now=None):
    """Adds a scan's devices to the ones we already know. Devices that were not found this time stay on
    the list, marked offline. Returns `known`."""
    now = now or datetime.now()
    seen = set()
    for device in found:
        key = device["key"]
        seen.add(key)
        current = known.get(key)
        if current is None:
            known[key] = dict(device, first_seen=now, last_seen=now, online=True)
            continue
        keep_name = current.get("name") or ""
        current.update(device)
        current["name"] = device.get("name") or keep_name
        current["last_seen"] = now
        current["online"] = True
    found_gateway = any(device["is_gateway"] for device in found)
    for key, device in known.items():
        if key in seen:
            continue
        device["online"] = False
        device["is_this"] = False
        if found_gateway and device.get("is_gateway"):
            # The router has changed, so this one is no longer the gateway.
            device["is_gateway"] = False
            device["kind"] = guess_kind(device.get("name", ""), device.get("vendor", ""), device.get("mac", ""))
    return known


def display_name(device):
    """The best short name to show for a device."""
    if device.get("nickname"):
        return device["nickname"]
    if device.get("is_this"):
        return device.get("name") or "This computer"
    if device.get("is_gateway") and not device.get("name") and not device.get("vendor"):
        return "Your router"
    return device.get("name") or device.get("vendor") or ("Private address" if device.get("private_mac") else device["ip"])


def network_id(result):
    """A name for the network a scan was run on: its address range plus its router's MAC address,
    so two different home networks that both use 192.168.1.x are not mixed up."""
    mac = next((device["mac"] for device in result["devices"] if device.get("is_gateway")), "")
    return "%s|%s" % (result["network"], mac)


def ago(moment, now):
    """'just now', '5 min ago', 'today 14:02' or '20 Nov 14:02'."""
    seconds = int((now - moment).total_seconds())
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return "%d min ago" % (seconds // 60)
    if moment.date() == now.date():
        return moment.strftime("today %H:%M")
    return moment.strftime("%d %b %H:%M")


DEVICE_COLUMNS = ["Name", "IP address", "MAC address", "Maker", "Type", "Status", "First seen", "Last seen", "Trust"]
DEVICE_COLUMN_WIDTHS = [190, 120, 150, 170, 170, 90, 130, 130]


def device_type_text(device):
    if device.get("is_this"):
        return "This computer"
    if device.get("is_gateway"):
        return "Your router"
    return KIND_LABELS.get(device.get("kind"), "Device")


def device_rows(devices, now=None):
    """Turn devices into table rows (see RowTableModel for the row format)."""
    now = now or datetime.now()
    rows = []
    for device in devices:
        if device.get("is_this"):
            trust, rank = "This computer", 2
        elif not device.get("approved", True):
            trust, rank = "New", 0
        else:
            trust, rank = "Known", 1
        name = display_name(device)
        maker = device.get("vendor") or ("Hidden (private address)" if device.get("private_mac") else "")
        kind = device_type_text(device)
        status = "Online" if device["online"] else "Offline"
        cells = [name, device["ip"], device.get("mac") or "", maker, kind, status,
                 ago(device["first_seen"], now), ago(device["last_seen"], now), trust]
        rows.append({
            "key": device["key"],
            "trust": trust,
            "cells": cells,
            # New devices sort first, then online ones
            "sort": [name.lower(), ip_sort_key(device["ip"]), cells[2], maker.lower(), kind.lower(),
                     0 if device["online"] else 1, int(device["first_seen"].timestamp()),
                     int(device["last_seen"].timestamp()), rank],
            "search": " ".join([name, device["ip"], cells[2], maker, kind, status, trust]).lower(),
        })
    return rows

