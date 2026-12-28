"""Which names this computer looked up recently, from Windows' own DNS cache. No Qt code in here.

Windows keeps every recent name lookup (www.example.com -> 93.184.215.14) in its DNS client cache. Reading it needs
no administrator rights and sends nothing anywhere. Tracewire reads it every minute and remembers, for 24 hours, which
names each address was looked up as. That lets threat detections and Investigate say which website or service an
address belongs to, and lets domain threat feeds (added with ThreatFox and URLhaus) match lookups of bad domains.

Limits, said plainly: the cache does not say which program asked, entries expire quickly (often within minutes),
and programs that use their own encrypted DNS (DNS over HTTPS in some browsers) do not appear in it.
"""

import ipaddress
import json
import re
import time

from . import netmap

KEEP_SECONDS = 24 * 3600
MAX_NAMES_PER_ADDRESS = 8
_PS_COMMAND = ("Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object Entry,Name,Type,Data | "
               "ConvertTo-Json -Compress")


def _address(text):
    try:
        return str(ipaddress.ip_address(str(text).strip()))
    except ValueError:
        return ""


def _clean_name(text):
    name = str(text or "").strip().rstrip(".").lower()
    return name if name and "." in name and " " not in name else ""


def parse_powershell(text):
    """Get-DnsClientCache as JSON -> [(name, address)] for address records (type 1 = A, 28 = AAAA)."""
    text = (text or "").strip()
    if not text:
        return []
    try:
        items = json.loads(text)
    except ValueError:
        return []
    if isinstance(items, dict):
        items = [items]
    pairs = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or item.get("Type") not in (1, 28):
            continue
        address = _address(item.get("Data"))
        if not address:
            continue
        for field in ("Entry", "Name"):  # what was asked for, and the record's own name (after any CNAME)
            name = _clean_name(item.get(field))
            if name and (name, address) not in pairs:
                pairs.append((name, address))
    return pairs


_RECORD_NAME = re.compile(r"^\s*Record Name[ .]*:\s*(\S+)", re.IGNORECASE)
_ADDRESS_RECORD = re.compile(r"^\s*(?:A \(Host\)|AAAA) Record[ .]*:\s*(\S+)", re.IGNORECASE)


def parse_displaydns(text):
    """'ipconfig /displaydns' (English Windows) -> [(name, address)]."""
    pairs, name = [], ""
    for line in (text or "").splitlines():
        match = _RECORD_NAME.match(line)
        if match:
            name = _clean_name(match.group(1))
            continue
        match = _ADDRESS_RECORD.match(line)
        if match and name:
            address = _address(match.group(1))
            if address:
                pairs.append((name, address))
    return pairs


def read_cache(runner=None):
    """[(name, address)] from Windows' DNS cache. Empty when not on Windows or when nothing could be read."""
    runner = runner or netmap.run_command
    if not netmap.IS_WINDOWS and runner is netmap.run_command:
        return []
    pairs = parse_powershell(runner(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_COMMAND],
                                    timeout=20))
    if not pairs:
        pairs = parse_displaydns(runner(["ipconfig", "/displaydns"], timeout=20))
    return pairs


class DnsNames:
    """Remembers address -> names (and name -> addresses) from recent lookups."""

    def __init__(self, keep_seconds=KEEP_SECONDS):
        self.keep = keep_seconds
        self.by_address = {}   # address -> {name: last seen}
        self.by_name = {}      # name -> {address: last seen}
        self.updated = None

    def add(self, pairs, now=None):
        now = time.time() if now is None else now
        for name, address in pairs:
            self.by_address.setdefault(address, {})[name] = now
            self.by_name.setdefault(name, {})[address] = now
        self.updated = now
        self._prune(now)

    def _prune(self, now):
        cutoff = now - self.keep
        for table in (self.by_address, self.by_name):
            for key in list(table):
                kept = {item: seen for item, seen in table[key].items() if seen >= cutoff}
                if kept:
                    table[key] = kept
                else:
                    del table[key]

    def names_for(self, address):
        """Names this address was looked up as, most recent first."""
        names = self.by_address.get(_address(address) or str(address), {})
        return [name for name, _seen in sorted(names.items(), key=lambda item: -item[1])][:MAX_NAMES_PER_ADDRESS]

    def label(self, address):
        """'1.2.3.4 (www.example.com)' or just the address."""
        names = self.names_for(address)
        if not names:
            return str(address)
        return "%s (%s%s)" % (address, names[0], ", +%d more" % (len(names) - 1) if len(names) > 1 else "")

    @property
    def size(self):
        return len(self.by_name)
