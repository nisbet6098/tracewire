"""Evidence for a case: the program's file (hashes and digital signature), the indicators involved, its past contacts
from History, and links to look them up online. No Qt code in here.

What it does, and does not do:
- Hashes are worked out on this computer by reading the program's file (SHA-256, plus MD5 because some threat
  feeds still list MD5). They are checked against the ThreatFox hashes Tracewire already has. Nothing is uploaded.
- The digital signature is read with Windows' own Get-AuthenticodeSignature: who signed the file, and whether the
  signature is valid. A valid signature from a known company is reassuring, not proof; a missing or broken one on a
  program that talks to bad addresses is a strong warning sign.
- Lookup links (VirusTotal, AbuseIPDB, ThreatFox, Shodan) only open in your browser when you click them. Tracewire
  never sends anything to those sites itself.
"""

import hashlib
import ipaddress
import json
import os
import urllib.parse
from datetime import datetime

from . import netmap

CHUNK = 1024 * 1024
MAX_HASH_BYTES = 2 * 1024 * 1024 * 1024   # files over 2 GB are not hashed (not a program you would check this way)

SIGNATURE_MEANING = {
    "Valid": "Signed, and the signature checks out.",
    "NotSigned": "Not signed. Most installed software from well-known companies is signed; many malicious files "
                 "are not.",
    "HashMismatch": "Signed, but the file has been changed since it was signed. Treat it as untrustworthy.",
    "NotTrusted": "Signed, but with a certificate Windows does not trust (self-made, revoked or expired).",
    "UnknownError": "Windows could not check the signature.",
    "NotSupportedFileFormat": "This kind of file cannot carry a signature.",
    "Incompatible": "Windows could not check this signature.",
}


# ---------------------------------------------------------------------------------------------
# The program's file

def file_hashes(path):
    """{"sha256", "md5", "size", "modified"} for a file, or {"error"}."""
    try:
        size = os.path.getsize(path)
        if size > MAX_HASH_BYTES:
            return {"error": "The file is over 2 GB, so it was not hashed.", "size": size}
        sha256, md5 = hashlib.sha256(), hashlib.md5()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(CHUNK), b""):
                sha256.update(chunk)
                md5.update(chunk)
        modified = datetime.fromtimestamp(os.path.getmtime(path)).strftime("%d %b %Y %H:%M")
        return {"sha256": sha256.hexdigest(), "md5": md5.hexdigest(), "size": size, "modified": modified}
    except PermissionError:
        return {"error": "Windows did not let Tracewire read the file (starting Tracewire as administrator may help)."}
    except OSError as problem:
        return {"error": "The file could not be read: %s" % problem}


def _ps_quote(text):
    """A PowerShell single-quoted string: nothing inside it is run, quotes are doubled."""
    return "'" + str(text).replace("'", "''") + "'"


def signature_command(path):
    return ("$s = Get-AuthenticodeSignature -LiteralPath %s; [pscustomobject]@{Status = $s.Status.ToString(); "
            "Message = $s.StatusMessage; Signer = $s.SignerCertificate.Subject; Issuer = $s.SignerCertificate.Issuer; "
            "Expires = if ($s.SignerCertificate) { $s.SignerCertificate.NotAfter.ToString('yyyy-MM-dd') } else { '' }; "
            "Timestamped = [bool]$s.TimeStamperCertificate} | ConvertTo-Json -Compress" % _ps_quote(path))


def _cn(subject):
    """'CN=Microsoft Corporation, O=Microsoft Corporation, ...' -> 'Microsoft Corporation'."""
    for part in str(subject or "").split(","):
        part = part.strip()
        if part.upper().startswith("CN="):
            return part[3:].strip().strip('"')
    return str(subject or "").strip()


def parse_signature(text):
    """Get-AuthenticodeSignature's JSON (from signature_command) -> {"status", "meaning", "signer", "issuer", ...}."""
    try:
        data = json.loads((text or "").strip())
    except ValueError:
        return {"status": "Unknown", "meaning": "Windows did not report a signature result.", "signer": "",
                "issuer": "", "expires": "", "timestamped": False}
    status = str(data.get("Status") or "Unknown")
    return {"status": status, "meaning": SIGNATURE_MEANING.get(status, str(data.get("Message") or "")),
            "signer": _cn(data.get("Signer")), "issuer": _cn(data.get("Issuer")),
            "expires": str(data.get("Expires") or ""), "timestamped": bool(data.get("Timestamped"))}


def read_signature(path, runner=None):
    runner = runner or netmap.run_command
    if not netmap.IS_WINDOWS and runner is netmap.run_command:
        return {"status": "Unknown", "meaning": "Signatures can only be checked on Windows.", "signer": "",
                "issuer": "", "expires": "", "timestamped": False}
    return parse_signature(runner(["powershell", "-NoProfile", "-NonInteractive", "-Command", signature_command(path)],
                                  timeout=30))


def unusual_folder(path):
    """A plain description of an unusual folder the file is in (Temp, Downloads...), or ''."""
    from .investigate import unusual_folder as described
    return described(path)


def program_paths(program, rows, process_lister=None):
    """Where a program's file is: from its live connections' processes, or any running process with that name.
    Returns a sorted list of paths (empty if it is not running)."""
    import psutil
    paths = set()
    pids = {row["key"][5] for row in rows if row["cells"][0] == program and row["key"][5]}
    for pid in pids:
        try:
            exe = psutil.Process(pid).exe()
            if exe:
                paths.add(exe)
        except (psutil.Error, OSError):
            continue
    if not paths and program and program not in ("-", "System", "Network"):
        lister = process_lister or (lambda: psutil.process_iter(["name", "exe"]))
        for process in lister():
            try:
                info = process.info
                if (info.get("name") or "").lower() == program.lower() and info.get("exe"):
                    paths.add(info["exe"])
            except (psutil.Error, OSError, AttributeError):
                continue
    return sorted(paths)


def examine_file(path, matcher=None, runner=None):
    """Everything about one program file: hashes, signature, folder, and any ThreatFox hash match."""
    result = {"path": path, "checked": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    result.update(file_hashes(path))
    result["signature"] = read_signature(path, runner)
    result["folder_warning"] = unusual_folder(path)
    result["hash_matches"] = []
    if matcher is not None:
        for value in (result.get("sha256"), result.get("md5")):
            for match in matcher.hashes.get(value or "", []):
                result["hash_matches"].append("%s lists this file as %s" % (match["source"], match["label"]))
    return result


def file_findings(result):
    """Plain-English points about one examined file: [(level, text)], level "bad", "warn" or "ok"."""
    points = []
    if result.get("hash_matches"):
        points += [("bad", text) for text in result["hash_matches"]]
    signature = result.get("signature") or {}
    status = signature.get("status")
    if status == "Valid":
        points.append(("ok", "Signed by %s (certificate from %s)." % (signature.get("signer") or "?",
                                                                     signature.get("issuer") or "?")))
    elif status:
        points.append(("bad" if status in ("HashMismatch", "NotTrusted") else "warn",
                       "Signature: %s" % (signature.get("meaning") or status)))
    if result.get("folder_warning"):
        points.append(("warn", "It runs from %s." % result["folder_warning"]))
    if result.get("error"):
        points.append(("warn", result["error"]))
    return points


# ---------------------------------------------------------------------------------------------
# Indicators and lookup links

def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def indicators(detection_items, files=()):
    """The indicators of a case: [{"type", "value", "from"}], without repeats.
    detection_items: the case's detections (dicts from DetectionStore). files: examined files (examine_file)."""
    found, seen = [], set()

    def add(kind, value, source):
        if value and (kind, value) not in seen:
            seen.add((kind, value))
            found.append({"type": kind, "value": str(value), "from": source})

    for item in detection_items:
        try:
            key = json.loads(item["id"])
        except (ValueError, KeyError, TypeError):
            continue
        kind, source = key[0] if key else "", item.get("title", "")
        if kind in ("threat", "pastthreat") and len(key) >= 3:
            add("IP address" if _is_ip(key[2]) else "Domain", key[2], source)
        elif kind == "badlookup" and len(key) >= 3:
            add("Domain", key[2], source)
        elif kind in ("newlisten", "exposed") and len(key) >= 3:
            add("Port", "%s %s" % (key[1], key[2]), source)
        elif kind == "incoming" and len(key) >= 4:
            add("IP address" if _is_ip(str(key[3])) else "Address", key[3], source)
        if item.get("program") and item["program"] not in ("-", "Network"):
            add("Program", item["program"], source)
    for result in files:
        add("File path", result.get("path"), "Examined file")
        add("SHA-256", result.get("sha256"), "Examined file")
        add("MD5", result.get("md5"), "Examined file")
    return found


def lookup_links(indicator):
    """[(site name, url)] to look one indicator up in a browser. Empty for kinds with no useful lookup."""
    kind, value = indicator["type"], indicator["value"]
    quoted = urllib.parse.quote(value, safe="")
    if kind == "IP address":
        return [("VirusTotal", "https://www.virustotal.com/gui/ip-address/%s" % quoted),
                ("AbuseIPDB", "https://www.abuseipdb.com/check/%s" % quoted),
                ("ThreatFox", "https://threatfox.abuse.ch/browse.php?search=ioc%%3A%s" % quoted),
                ("Shodan", "https://www.shodan.io/host/%s" % quoted)]
    if kind == "Domain":
        return [("VirusTotal", "https://www.virustotal.com/gui/domain/%s" % quoted),
                ("ThreatFox", "https://threatfox.abuse.ch/browse.php?search=ioc%%3A%s" % quoted),
                ("URLhaus", "https://urlhaus.abuse.ch/browse.php?search=%s" % quoted)]
    if kind in ("SHA-256", "MD5"):
        return [("VirusTotal", "https://www.virustotal.com/gui/file/%s" % quoted),
                ("MalwareBazaar", "https://bazaar.abuse.ch/browse.php?search=%s%%3A%s"
                 % ("sha256" if kind == "SHA-256" else "md5", quoted))]
    return []


# ---------------------------------------------------------------------------------------------
# Past contacts for the timeline

def _short(text):
    """'2026-12-05T21:20:00' -> '05 Dec 21:20'."""
    try:
        return datetime.strptime(str(text).replace("T", " ")[:19], "%Y-%m-%d %H:%M:%S").strftime("%d %b %H:%M")
    except ValueError:
        return str(text or "")


def history_entries(history_db, programs, names=None, limit=40):
    """What the case's programs connected to, from saved History: [(time text, source, text)] for the timeline."""
    if history_db is None:
        return []
    entries = []
    for program in programs:
        if not program or program in ("-", "Network"):
            continue
        try:
            contacts = history_db.contacts_for(program, limit)
        except Exception:
            continue
        for contact in contacts:
            shown = names.label(contact["address"]) if names is not None else contact["address"]
            first = str(contact["first_seen"]).replace("T", " ")[:19]
            last = _short(contact["last_seen"])
            entries.append((first, "History: %s" % program,
                            "Connected to %s port %s (%s), until %s" % (shown, contact["port"], contact["protocol"],
                                                                        last)))
    return entries
