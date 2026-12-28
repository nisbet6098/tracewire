"""Vulnerabilities: which known, actively exploited security flaws matter to this computer. No Qt code in here.

Sources (all free, no account needed):
- CISA KEV, the Known Exploited Vulnerabilities catalog: flaws that attackers are using right now. US government
  data, public domain. Read twice a day.
- EPSS (Exploit Prediction Scoring System, by FIRST): for every CVE, the chance it will be exploited in the next
  30 days. One file a day.
- NVD (the US National Vulnerability Database): severity scores and details for one CVE when you look at it, and the
  newly published critical CVEs. Without an API key the NVD allows 5 requests in 30 seconds, so requests are spaced.
  "This product uses the NVD API but is not endorsed or certified by the NVD."

Matching to this computer: the installed programs are read from the Windows uninstall list (the same list as
Settings > Apps; nothing is scanned or changed). KEV names a vendor and product but not exact versions, so a match
means "you have this program, and this flaw in it is being exploited: make sure it is up to date". For Windows, the
date of the last installed update is compared with the date CISA listed each flaw.
"""

import csv
import gzip
import io
import json
import re
import sqlite3
import threading
import urllib.parse
from datetime import datetime, timedelta, timezone

from .settings import data_folder
from .threatfeeds import FeedError, download

KEV_URLS = ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json")
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
NVD_GAP_SECONDS = 7          # at most 5 requests in 30 seconds without a key: keep well under it
MAX_EPSS_TEXT = 200 * 1024 * 1024
RECENT_DAYS = 7
NEW_DAYS = 30                # an exploited flaw listed this recently needs checking, unless its version is proven fixed
NVD_RECHECK_SECONDS = 3 * 86400   # NVD details without version ranges (not analysed yet) are fetched again after this
UPDATE, FIXED, LIKELY = "update", "fixed", "likely"   # what an exploited flaw in your software means for you now

SOURCES = {
    "kev": {"name": "CISA Known Exploited Vulnerabilities", "every": 12 * 3600, "min_manual": 600,
            "what": "Flaws attackers are exploiting now (public domain, US government)"},
    "epss": {"name": "EPSS exploit prediction scores", "every": 24 * 3600, "min_manual": 3600,
             "what": "The chance each CVE is exploited in the next 30 days (by FIRST)"},
    "nvd_recent": {"name": "NVD new critical CVEs", "every": 6 * 3600, "min_manual": 600,
                   "what": "Critical CVEs published in the last %d days" % RECENT_DAYS},
}


# ---------------------------------------------------------------------------------------------
# Parsing

def parse_kev(data):
    """KEV JSON -> ([entry], {"version", "released", "count"})."""
    try:
        doc = json.loads(data.decode("utf-8-sig") if isinstance(data, bytes) else data)
        items = doc["vulnerabilities"]
    except (ValueError, KeyError, TypeError, UnicodeDecodeError) as problem:
        raise FeedError("The CISA list was not in the expected format.") from problem
    entries = []
    for item in items:
        cve = str(item.get("cveID") or "").strip().upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
            continue
        entries.append({
            "cve": cve, "vendor": str(item.get("vendorProject") or "").strip(),
            "product": str(item.get("product") or "").strip(), "name": str(item.get("vulnerabilityName") or "").strip(),
            "added": str(item.get("dateAdded") or "")[:10], "due": str(item.get("dueDate") or "")[:10],
            "description": str(item.get("shortDescription") or "").strip(),
            "action": str(item.get("requiredAction") or "").strip(),
            "ransomware": str(item.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
            "notes": str(item.get("notes") or "").strip(), "cwes": [str(c) for c in item.get("cwes") or []],
        })
    if not entries:
        raise FeedError("The CISA list was empty.")
    return entries, {"version": str(doc.get("catalogVersion") or ""), "released": str(doc.get("dateReleased") or "")[:10],
                     "count": len(entries)}


def parse_epss(data):
    """The daily EPSS file (gzip CSV) -> ([(cve, score, percentile)], {"model", "date"})."""
    try:
        raw = gzip.GzipFile(fileobj=io.BytesIO(data)).read(MAX_EPSS_TEXT + 1) if data[:2] == b"\x1f\x8b" else data
    except (OSError, EOFError) as problem:
        raise FeedError("The EPSS file could not be unpacked.") from problem
    if len(raw) > MAX_EPSS_TEXT:
        raise FeedError("The EPSS file was unexpectedly large, so it was not used.")
    text = raw.decode("utf-8", errors="replace")
    meta = {"model": "", "date": ""}
    lines = text.splitlines()
    if lines and lines[0].startswith("#"):
        for part in lines[0].lstrip("#").split(","):
            key, _sep, value = part.partition(":")
            if key.strip() == "model_version":
                meta["model"] = value.strip()
            elif key.strip() == "score_date":
                meta["date"] = value.strip()[:10]
        lines = lines[1:]
    scores = []
    for row in csv.DictReader(lines):
        try:
            cve = row["cve"].strip().upper()
            scores.append((cve, float(row["epss"]), float(row["percentile"])))
        except (KeyError, ValueError, AttributeError):
            continue
    if len(scores) < 1000:
        raise FeedError("The EPSS file had too few scores (%d), so it was not used." % len(scores))
    return scores, meta


def _cvss(metrics):
    """(score, severity, vector, version) from an NVD metrics block, preferring v4.0, then v3.1, v3.0, v2."""
    for name, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
                          ("cvssMetricV2", "2.0")):
        entries = metrics.get(name) or []
        if not entries:
            continue
        primary = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = primary.get("cvssData") or {}
        severity = data.get("baseSeverity") or primary.get("baseSeverity") or ""
        try:
            score = float(data.get("baseScore"))
        except (TypeError, ValueError):
            continue
        return score, str(severity).title(), str(data.get("vectorString") or ""), version
    return None, "", "", ""


def _cpe_products(configurations):
    """'vendor product' names from the vulnerable CPEs, in order, without repeats."""
    found = []
    for config in configurations or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable"):
                    continue
                parts = str(match.get("criteria") or "").split(":")
                if len(parts) > 5:
                    name = "%s %s" % (parts[3].replace("_", " "), parts[4].replace("_", " "))
                    if name not in found:
                        found.append(name)
    return found


def _cpe_ranges(configurations):
    """Which versions are affected, per product: [{"vendor", "product", "version", "start_incl", "start_excl",
    "end_incl", "end_excl"}] from the vulnerable CPEs (an empty bound is "")."""
    found = []
    for config in configurations or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable"):
                    continue
                parts = str(match.get("criteria") or "").split(":")
                if len(parts) <= 5:
                    continue
                entry = {"vendor": parts[3], "product": parts[4],
                         "version": parts[5] if parts[5] not in ("*", "-", "") else "",
                         "start_incl": match.get("versionStartIncluding") or "",
                         "start_excl": match.get("versionStartExcluding") or "",
                         "end_incl": match.get("versionEndIncluding") or "",
                         "end_excl": match.get("versionEndExcluding") or ""}
                if entry not in found:
                    found.append(entry)
    return found[:60]


def parse_nvd(data):
    """An NVD CVE API 2.0 answer -> [entry]."""
    try:
        doc = json.loads(data.decode("utf-8") if isinstance(data, bytes) else data)
        items = doc.get("vulnerabilities") or []
    except (ValueError, AttributeError, UnicodeDecodeError) as problem:
        raise FeedError("The NVD answer was not in the expected format.") from problem
    entries = []
    for item in items:
        cve = item.get("cve") or {}
        if not cve.get("id"):
            continue
        description = next((d.get("value", "") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
        score, severity, vector, version = _cvss(cve.get("metrics") or {})
        cwes = []
        for weakness in cve.get("weaknesses") or []:
            for entry in weakness.get("description") or []:
                value = entry.get("value", "")
                if value.startswith("CWE-") and value not in cwes:
                    cwes.append(value)
        entries.append({
            "cve": cve["id"].upper(), "published": str(cve.get("published") or "")[:16].replace("T", " "),
            "modified": str(cve.get("lastModified") or "")[:16].replace("T", " "),
            "status": str(cve.get("vulnStatus") or ""), "description": description.strip(),
            "score": score, "severity": severity, "vector": vector, "cvss_version": version, "cwes": cwes,
            "products": _cpe_products(cve.get("configurations"))[:12],
            "ranges": _cpe_ranges(cve.get("configurations")),
            "references": [r.get("url") for r in (cve.get("references") or []) if r.get("url")][:12],
            "kev": bool(cve.get("cisaExploitAdd")),
        })
    return entries


def nvd_recent_url(now=None, days=RECENT_DAYS, severity="CRITICAL"):
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    start = now - timedelta(days=days)
    return "%s?%s" % (NVD_API, urllib.parse.urlencode({
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"), "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "cvssV3Severity": severity, "noRejected": "", "resultsPerPage": 500}).replace("noRejected=&", "noRejected&"))


def nvd_cve_url(cve):
    return "%s?cveId=%s" % (NVD_API, urllib.parse.quote(cve))


def fetch(source, downloader=download):
    """Download one source. Returns raw bytes. KEV falls back to CISA's own GitHub copy if cisa.gov refuses."""
    if source == "kev":
        problem = None
        for url in KEV_URLS:
            try:
                return downloader(url)
            except FeedError as error:
                problem = error
        raise problem
    if source == "epss":
        return downloader(EPSS_URL)
    if source == "nvd_recent":
        return downloader(nvd_recent_url())
    raise FeedError("Unknown source %s." % source)


# ---------------------------------------------------------------------------------------------
# What is installed

UNINSTALL_KEYS = (
    ("HKEY_LOCAL_MACHINE", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKEY_LOCAL_MACHINE", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKEY_CURRENT_USER", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
)


def installed_software(reader=None):
    """[{"name", "version", "publisher", "installed"}] from the Windows uninstall list (Settings > Apps).
    reader: for tests, a function returning the raw entries. Updates and system components are left out."""
    raw = reader() if reader else _read_uninstall()
    found, seen = [], set()
    for entry in raw:
        name = str(entry.get("DisplayName") or "").strip()
        if not name or entry.get("SystemComponent") == 1 or entry.get("ParentKeyName") or \
                re.search(r"\b(KB\d{6,}|Security Update|Hotfix)\b", name, re.I):
            continue
        version = str(entry.get("DisplayVersion") or "").strip()
        key = (name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        installed = str(entry.get("InstallDate") or "").strip()
        if re.fullmatch(r"\d{8}", installed):
            installed = "%s-%s-%s" % (installed[:4], installed[4:6], installed[6:])
        else:
            installed = ""
        found.append({"name": name, "version": version, "publisher": str(entry.get("Publisher") or "").strip(),
                      "installed": installed})
    found.sort(key=lambda s: s["name"].lower())
    return found


def _read_uninstall():
    try:
        import winreg
    except ImportError:
        return []
    entries = []
    for hive_name, path in UNINSTALL_KEYS:
        hive = getattr(winreg, hive_name)
        try:
            root = winreg.OpenKey(hive, path)
        except OSError:
            continue
        with root:
            index = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                try:
                    with winreg.OpenKey(root, sub) as key:
                        entry = {}
                        for field in ("DisplayName", "DisplayVersion", "Publisher", "InstallDate", "SystemComponent",
                                      "ParentKeyName"):
                            try:
                                entry[field] = winreg.QueryValueEx(key, field)[0]
                            except OSError:
                                pass
                        entries.append(entry)
                except OSError:
                    continue
    return entries


def windows_info():
    """{"name": "Windows 11", "build": "26100", "version": "10.0.26100"} (best effort)."""
    import platform
    import sys
    info = {"name": "Windows", "build": "", "version": platform.version()}
    try:
        build = sys.getwindowsversion().build
        info["build"] = str(build)
        info["name"] = "Windows 11" if build >= 22000 else "Windows 10" if build >= 10240 else "Windows"
    except AttributeError:
        info["name"] = platform.system() or "Unknown"
    return info


LAST_UPDATE_COMMAND = ("Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | "
                       "Select-Object -First 1 @{n='Id';e={$_.HotFixID}}, @{n='On';e={$_.InstalledOn.ToString('yyyy-MM-dd')}}"
                       " | ConvertTo-Json -Compress")


def parse_last_update(text):
    """Get-HotFix JSON -> {"id", "date"} or None."""
    try:
        data = json.loads((text or "").strip())
    except ValueError:
        return None
    if isinstance(data, list):
        data = data[0] if data else {}
    date = str((data or {}).get("On") or "")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        return None
    return {"id": str(data.get("Id") or ""), "date": date}


def last_windows_update(runner=None):
    from . import netmap
    runner = runner or netmap.run_command
    if not netmap.IS_WINDOWS and runner is netmap.run_command:
        return None
    return parse_last_update(runner(["powershell", "-NoProfile", "-NonInteractive", "-Command", LAST_UPDATE_COMMAND],
                                    timeout=60))


# ---------------------------------------------------------------------------------------------
# Matching flaws to what is installed

_STOP = {"and", "the", "for", "multiple", "products", "product", "inc", "corp", "corporation", "ltd", "llc", "co",
         "software", "systems", "technologies", "microsoft", "server", "client", "app", "apps", "platform", "suite",
         "edition", "framework", "service", "services", "of", "in", "on", "with", "x64", "x86", "64", "bit"}
# KEV product words -> names of installed programs they affect (KEV names the engine, not the browser)
_ALIASES = {   # KEV product word -> (vendor it must come from, names of installed programs it affects)
    "chromium": ("google", ("google chrome", "microsoft edge", "brave", "opera", "vivaldi")),
    "chrome": ("google", ("google chrome",)),
    "edge": ("microsoft", ("microsoft edge",)),
    "office": ("microsoft", ("microsoft office", "microsoft 365", "office 16")),
    "word": ("microsoft", ("microsoft office", "microsoft 365", "microsoft word")),
    "excel": ("microsoft", ("microsoft office", "microsoft 365", "microsoft excel")),
    "outlook": ("microsoft", ("microsoft office", "microsoft 365", "microsoft outlook")),
    "powerpoint": ("microsoft", ("microsoft office", "microsoft 365", "microsoft powerpoint")),
    "teams": ("microsoft", ("microsoft teams",)),
    "acrobat": ("adobe", ("adobe acrobat",)),
    "reader": ("adobe", ("adobe acrobat", "adobe reader")),
    "java": ("oracle", ("java ", "java(tm)", "java 8", "jre", "jdk", "openjdk")),
    "firefox": ("mozilla", ("firefox",)),
    "thunderbird": ("mozilla", ("thunderbird",)),
}


# Product words too common to identify a program without its vendor also matching
_GENERIC = {"windows", "office", "server", "exchange", "remote", "desktop", "management", "manager", "security",
            "secure", "gateway", "connect", "internet", "explorer", "access", "mobile", "update", "updater", "cloud",
            "agent", "endpoint", "network", "router", "firewall", "portal", "player", "viewer", "reader", "studio",
            "workstation", "enterprise", "center", "console", "monitor", "driver", "drivers", "control", "runtime",
            "toolkit", "tools", "support", "assistant", "launcher", "helper", "collaboration", "communications"}


def _words(text):
    return [w for w in re.split(r"[^a-z0-9+#-]+", str(text).lower()) if w]


def is_windows_flaw(entry):
    vendor, product = entry["vendor"].lower(), entry["product"].lower()
    return vendor == "microsoft" and ("windows" in product or "win32k" in product) and "server" not in product


def match_software(entry, software):
    """The installed programs a KEV entry is about: [{"name", "version", ...}] (may be empty)."""
    vendor, product = entry["vendor"].lower(), entry["product"].lower()
    names = [(s, s["name"].lower(), s["publisher"].lower()) for s in software]
    # Nicknames first: browsers built on Chromium, Office apps, Java...
    for word, (alias_vendor, targets) in _ALIASES.items():
        if alias_vendor in vendor and re.search(r"(?<![a-z0-9])%s(?![a-z0-9])" % re.escape(word), product):
            return [s for s, name, _pub in names if any(t in name for t in targets)]
    if vendor == "microsoft" and ("windows" in product or "win32k" in product or "internet explorer" in product):
        return []        # Windows itself is checked against the last update instead
    product_words = [w for w in _words(product) if w not in _STOP and len(w) >= 3]
    vendor_words = [w for w in _words(vendor) if len(w) >= 3 and w not in ("inc", "corp", "ltd", "llc", "the", "and")]
    if not product_words:
        return []
    hits = []
    for s, name, publisher in names:
        name_words = set(_words(name))
        if not all(w in name_words or (len(w) >= 5 and w in name) for w in product_words):
            continue        # every meaningful word of the product must be in the program's name
        vendor_ok = not vendor_words or any(v in name or v in publisher for v in vendor_words)
        distinctive = len(product_words[0]) >= 5 and product_words[0] not in _GENERIC and product_words[0] in name_words
        if not vendor_ok and not distinctive:
            continue
        hits.append(s)
    return hits


def analyse(entries, software, last_update=None, now=None):
    """For each KEV entry: what it means for this computer.
    Returns {cve: {"software": [...], "windows": bool, "after_update": bool}}, only for entries that apply."""
    now = now or datetime.now()
    result = {}
    for entry in entries:
        if is_windows_flaw(entry):
            after = bool(last_update and entry["added"] > last_update["date"])
            result[entry["cve"]] = {"software": [], "windows": True, "after_update": after}
            continue
        hits = match_software(entry, software)
        if hits:
            result[entry["cve"]] = {"software": hits, "windows": False, "after_update": False}
    return result


def version_tuple(text):
    """'131.0.6778.108' -> (131, 0, 6778, 108); None if there are no numbers."""
    numbers = re.findall(r"\d+", str(text or ""))
    return tuple(int(n) for n in numbers[:6]) if numbers else None


def _cmp(a, b):
    width = max(len(a), len(b))
    a, b = a + (0,) * (width - len(a)), b + (0,) * (width - len(b))
    return (a > b) - (a < b)


def _range_fits(rng, software):
    """Is this CPE about this installed program? (chrome -> Google Chrome; edge_chromium -> Microsoft Edge)"""
    product = rng["product"].lower().replace("_chromium", "")
    words = [w for w in re.split(r"[^a-z0-9+]+", product) if w and w not in ("for", "and")]
    name = software["name"].lower()
    name_words = set(_words(name))
    if not words or not all(w in name_words or (len(w) >= 5 and w in name) for w in words):
        return False
    vendor = rng["vendor"].lower().replace("_", " ")
    return vendor in name or vendor in software["publisher"].lower() or vendor.split(" ")[0] in name


def version_verdict(nvd, software):
    """Compare an installed program's version with the NVD's affected versions.
    Returns (FIXED or UPDATE, the version the fix arrived in or "") or None when it cannot be told."""
    if not nvd or not nvd.get("ranges"):
        return None
    installed = version_tuple(software.get("version"))
    if installed is None:
        return None
    ranges = [r for r in nvd["ranges"] if _range_fits(r, software)]
    if not ranges:
        return _edge_from_chrome(nvd, software, installed)
    upper, exact = [], []
    for rng in ranges:
        if rng["version"] and not any(rng[k] for k in ("start_incl", "start_excl", "end_incl", "end_excl")):
            version = version_tuple(rng["version"])
            if version is not None:
                exact.append(version)
                if _cmp(installed, version) == 0:
                    return UPDATE, ""
            continue
        low_incl, low_excl = version_tuple(rng["start_incl"]), version_tuple(rng["start_excl"])
        high_incl, high_excl = version_tuple(rng["end_incl"]), version_tuple(rng["end_excl"])
        above = (low_incl is None or _cmp(installed, low_incl) >= 0) and (low_excl is None or _cmp(installed, low_excl) > 0)
        below = (high_incl is None or _cmp(installed, high_incl) <= 0) and (high_excl is None or _cmp(installed, high_excl) < 0)
        if high_incl is None and high_excl is None:
            if above and (low_incl or low_excl):
                return UPDATE, ""            # every version from here on is affected
            continue
        if above and below:
            return UPDATE, rng["end_excl"] or ""
        upper.append(rng["end_excl"] or rng["end_incl"])
    if upper:
        return FIXED, max(upper, key=lambda v: version_tuple(v) or ())
    if exact and all(_cmp(installed, v) > 0 for v in exact):
        return FIXED, ""
    return None


def _edge_from_chrome(nvd, software, installed):
    """Microsoft Edge's main version number is the Chromium version it is built on (Edge 131 = Chromium 131). The NVD
    usually lists Chromium flaws against Chrome only, so Edge is judged by main version against Chrome's fix:
    a newer main version has the fix; an older one does not; the same main version cannot be told."""
    if "microsoft edge" not in software["name"].lower():
        return None
    fixes = [version_tuple(r["end_excl"]) for r in nvd["ranges"]
             if r["vendor"] == "google" and r["product"] == "chrome" and r["end_excl"]]
    fixes = [f for f in fixes if f]
    if not fixes:
        return None
    fix_major = max(fixes)[0]
    if installed[0] > fix_major:
        return FIXED, "Chromium %d" % fix_major
    if installed[0] < fix_major:
        return UPDATE, "Chromium %d" % fix_major
    return None


def assess(entry, applied, nvd=None, last_update=None, now=None, new_days=NEW_DAYS):
    """What one exploited flaw means for this PC now: (state, reason, notes).
    state: UPDATE (needs attention), FIXED (proven by the version or the Windows update date) or LIKELY (old listing,
    almost certainly fixed by updates, but the version could not be checked). notes: [(program, state, text)]."""
    now = now or datetime.now()
    if applied["windows"]:
        if not last_update:
            return LIKELY, "The date of your last Windows update could not be read.", []
        if applied["after_update"]:
            return UPDATE, "CISA listed it on %s, after your last Windows update (%s): run Windows Update." % (
                entry["added"], last_update["date"]), []
        return FIXED, "Your last Windows update (%s) is newer than the listing (%s), so the fix is most likely " \
                      "installed." % (last_update["date"], entry["added"]), []
    try:
        age = (now.date() - datetime.strptime(entry["added"], "%Y-%m-%d").date()).days
    except ValueError:
        age = 9999
    notes = []
    for software in applied["software"]:
        version = software.get("version") or "?"
        verdict = version_verdict(nvd, software)
        if verdict and verdict[0] == UPDATE:
            notes.append((software["name"], UPDATE, "Version %s is affected%s. Update it." % (
                version, " (fixed in %s)" % verdict[1] if verdict[1] else "")))
        elif verdict:
            notes.append((software["name"], FIXED, "Version %s is newer than the fix%s." % (
                version, " (%s)" % verdict[1] if verdict[1] else "")))
        elif age <= new_days:
            notes.append((software["name"], UPDATE, "Listed %d day%s ago and the version could not be checked: make "
                                                     "sure version %s is the latest." % (age, "" if age == 1 else "s",
                                                                                        version)))
        else:
            notes.append((software["name"], LIKELY, "Listed %s. Version %s could not be checked, but a program "
                                                     "that is kept updated will have the fix." % (entry["added"],
                                                                                               version)))
    states = [state for _name, state, _text in notes]
    state = UPDATE if UPDATE in states else LIKELY if LIKELY in states else FIXED
    reason = next((text for _n, st, text in notes if st == state), "")
    return state, reason, notes


def assess_all(applies, entries, nvd_lookup=None, last_update=None, now=None):
    """assess() for every flaw that applies; returns a new {cve: applied + state, reason, notes}."""
    by_cve = {e["cve"]: e for e in entries}
    result = {}
    for cve, applied in applies.items():
        entry = by_cve.get(cve)
        if entry is None:
            continue
        nvd = nvd_lookup(cve) if nvd_lookup and not applied["windows"] else None
        state, reason, notes = assess(entry, applied, nvd, last_update, now)
        result[cve] = dict(applied, state=state, reason=reason, notes=notes)
    return result


def alerts_for(entries, applies, last_update=None, now=None, new_days=NEW_DAYS):
    """Alerts for the Alerts page: one per affected product.
    - Windows: flaws CISA listed after your last Windows update (the fix may be missing).
    - Programs: flaws that need attention (assess_all): your version is affected, or the flaw was listed in the
      last NEW_DAYS days and the version could not be checked. Proven-fixed flaws never alert."""
    now = now or datetime.now()
    cutoff = (now - timedelta(days=new_days)).strftime("%Y-%m-%d")
    by_entry = {e["cve"]: e for e in entries}
    alerts = {}
    windows = sorted((by_entry[c] for c, a in applies.items() if a["windows"] and a["after_update"]),
                     key=lambda e: e["added"], reverse=True)
    if windows:
        key = ("vuln", "Windows")
        ransomware = any(e["ransomware"] for e in windows)
        alerts[key] = {
            "key": key, "severity": "High" if ransomware or len(windows) >= 3 else "Medium",
            "title": "Windows may be missing fixes for exploited flaws",
            "program": "Windows",
            "detail": "%d actively exploited Windows flaw%s (newest %s, listed %s) %s added to CISA's list after "
                      "your last Windows update (%s)%s." % (
                          len(windows), "" if len(windows) == 1 else "s", windows[0]["cve"], windows[0]["added"],
                          "was" if len(windows) == 1 else "were", last_update["date"] if last_update else "unknown",
                          "; at least one is used by ransomware" if ransomware else ""),
            "advice": "Run Windows Update (Settings > Windows Update > Check for updates) and restart when asked. "
                      "Threat Center > Vulnerabilities lists the flaws.",
        }
    groups = {}
    for cve, applied in applies.items():
        entry = by_entry.get(cve)
        if applied["windows"] or not entry:
            continue
        if "notes" in applied:          # assessed: only the programs that need attention
            flagged = {name for name, state, _text in applied["notes"] if state == UPDATE}
            targets = [s for s in applied["software"] if s["name"] in flagged]
        else:
            targets = applied["software"] if entry["added"] >= cutoff else []
        for software in targets:
            groups.setdefault(software["name"], (software, []))[1].append(entry)
    for name, (software, flaws) in groups.items():
        flaws.sort(key=lambda e: e["added"], reverse=True)
        key = ("vuln", name)
        ransomware = any(e["ransomware"] for e in flaws)
        alerts[key] = {
            "key": key, "severity": "High" if ransomware else "Medium",
            "title": "Exploited flaw in software you have installed",
            "program": name,
            "detail": "CISA added %s (%s) to its list of actively exploited flaws on %s%s. You have %s%s installed." % (
                flaws[0]["cve"], flaws[0]["name"] or flaws[0]["product"], flaws[0]["added"],
                " and %d more" % (len(flaws) - 1) if len(flaws) > 1 else "", name,
                " version %s" % software["version"] if software["version"] else ""),
            "advice": "Update %s to its latest version (most programs: Help > About, or the program's own updater). "
                      "If it updates itself, check it has. Threat Center > Vulnerabilities has the details." % name,
        }
    return alerts


# ---------------------------------------------------------------------------------------------
# Storage

class VulnStore:
    """vulns.db: the KEV catalog, EPSS scores, NVD details and when each source was last updated."""

    def __init__(self, path=None):
        self.path = path or (data_folder() / "vulns.db")
        self._lock = threading.Lock()
        self._conn = None
        self.kev = []                 # in memory: small (about 1,500 entries)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(
                "CREATE TABLE IF NOT EXISTS meta (source TEXT PRIMARY KEY, updated REAL, tried REAL, error TEXT, "
                "info TEXT);"
                "CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, added TEXT, data TEXT);"
                "CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, score REAL, percentile REAL);"
                "CREATE TABLE IF NOT EXISTS nvd (cve TEXT PRIMARY KEY, fetched REAL, data TEXT);")
            self._conn.commit()
            self.kev = [json.loads(row[0]) for row in self._run("SELECT data FROM kev ORDER BY added DESC", fetch=True)]
        except (OSError, sqlite3.Error, ValueError):
            self._conn = None

    def _run(self, sql, params=(), fetch=False, many=False):
        if self._conn is None:
            return [] if fetch else None
        with self._lock:
            try:
                cursor = self._conn.executemany(sql, params) if many else self._conn.execute(sql, params)
                rows = cursor.fetchall() if fetch else None
                self._conn.commit()
                return rows
            except sqlite3.Error:
                return [] if fetch else None

    # ---- status ----

    def status(self, source):
        rows = self._run("SELECT updated, tried, error, info FROM meta WHERE source = ?", (source,), fetch=True)
        if not rows:
            return {"updated": 0.0, "tried": 0.0, "error": "", "info": {}}
        updated, tried, error, info = rows[0]
        try:
            info = json.loads(info or "{}")
        except ValueError:
            info = {}
        return {"updated": updated or 0.0, "tried": tried or 0.0, "error": error or "", "info": info}

    def due(self, source, now):
        status = self.status(source)
        every = SOURCES[source]["every"]
        if status["error"] and status["tried"] > status["updated"]:
            return now - status["tried"] >= min(every, 3600)   # after a failure, try again within the hour
        return now - status["updated"] >= every

    def can_update_now(self, source, now):
        return now - self.status(source)["tried"] >= SOURCES[source]["min_manual"]

    def _mark(self, source, now, ok, error="", info=None):
        status = self.status(source)
        self._run("INSERT OR REPLACE INTO meta (source, updated, tried, error, info) VALUES (?, ?, ?, ?, ?)",
                  (source, now if ok else status["updated"], now, error,
                   json.dumps(info if info is not None else status["info"])))

    def update(self, source, now, fetcher=None):
        """Download and store one source. Returns (ok, message)."""
        try:
            data = (fetcher or fetch)(source)
            if source == "kev":
                entries, meta = parse_kev(data)
                self._run("DELETE FROM kev")
                self._run("INSERT INTO kev (cve, added, data) VALUES (?, ?, ?)",
                          [(e["cve"], e["added"], json.dumps(e)) for e in entries], many=True)
                self.kev = sorted(entries, key=lambda e: e["added"], reverse=True)
                info = meta
                message = "%d known exploited vulnerabilities" % len(entries)
            elif source == "epss":
                scores, meta = parse_epss(data)
                self._run("DELETE FROM epss")
                self._run("INSERT OR REPLACE INTO epss (cve, score, percentile) VALUES (?, ?, ?)", scores, many=True)
                info = dict(meta, count=len(scores))
                message = "%d CVE scores" % len(scores)
            elif source == "nvd_recent":
                entries = parse_nvd(data)
                for entry in entries:
                    self.put_nvd(entry, now)
                info = {"cves": [e["cve"] for e in sorted(entries, key=lambda e: e["published"], reverse=True)]}
                message = "%d new critical CVEs" % len(entries)
            else:
                raise FeedError("Unknown source.")
        except FeedError as problem:
            self._mark(source, now, False, str(problem))
            return False, str(problem)
        self._mark(source, now, True, "", info)
        return True, message

    # ---- reading ----

    def epss(self, cves):
        """{cve: (score, percentile)} for the CVEs that have a score."""
        cves = list(cves)
        found = {}
        for start in range(0, len(cves), 500):
            chunk = cves[start:start + 500]
            rows = self._run("SELECT cve, score, percentile FROM epss WHERE cve IN (%s)" % ",".join("?" * len(chunk)),
                             chunk, fetch=True)
            found.update({cve: (score, pct) for cve, score, pct in rows})
        return found

    def kev_entry(self, cve):
        return next((e for e in self.kev if e["cve"] == cve), None)

    def nvd(self, cve):
        rows = self._run("SELECT data FROM nvd WHERE cve = ?", (cve,), fetch=True)
        try:
            return json.loads(rows[0][0]) if rows else None
        except ValueError:
            return None

    def nvd_fetched(self, cve):
        rows = self._run("SELECT fetched FROM nvd WHERE cve = ?", (cve,), fetch=True)
        return rows[0][0] if rows else None

    def nvd_fresh(self, cve, now):
        """True if saved NVD details need no new fetch: they have version ranges, or were fetched recently."""
        entry = self.nvd(cve)
        if entry is None:
            return False
        return bool(entry.get("ranges")) or now - (self.nvd_fetched(cve) or 0) < NVD_RECHECK_SECONDS

    def put_nvd(self, entry, now):
        self._run("INSERT OR REPLACE INTO nvd (cve, fetched, data) VALUES (?, ?, ?)",
                  (entry["cve"], now, json.dumps(entry)))

    def recent(self):
        """The newly published critical CVEs from the last NVD check, newest first."""
        found = []
        for cve in self.status("nvd_recent")["info"].get("cves", []):
            entry = self.nvd(cve)
            if entry:
                found.append(entry)
        return found


class NvdQueue:
    """Fetches single CVEs from the NVD one at a time, spaced out to stay inside the public rate limit."""

    def __init__(self, store, done, downloader=download, clock=None, sleeper=None):
        import time
        self.store, self.done, self.downloader = store, done, downloader
        self.clock = clock or time.time
        self.sleeper = sleeper or time.sleep
        self.wanted = []
        self.busy = False
        self._last = 0.0
        self._lock = threading.Lock()

    def request(self, cve):
        """Ask for one CVE you are looking at (it goes first). Returns False if its details need no fetch."""
        if self.store.nvd_fresh(cve, self.clock()):
            return False
        with self._lock:
            if cve in self.wanted:
                self.wanted.remove(cve)
            self.wanted.insert(0, cve)
            del self.wanted[30:]
        self._kick()
        return True

    def request_many(self, cves, limit=25):
        """Queue several CVEs behind anything you are looking at (to check installed versions). Returns how many."""
        added = 0
        with self._lock:
            for cve in cves:
                if len(self.wanted) >= 30 or added >= limit:
                    break
                if cve not in self.wanted and not self.store.nvd_fresh(cve, self.clock()):
                    self.wanted.append(cve)
                    added += 1
        if added:
            self._kick()
        return added

    def _kick(self):
        with self._lock:
            if self.busy or not self.wanted:
                return
            self.busy = True
        threading.Thread(target=self._work, daemon=True).start()

    def _work(self):
        while True:
            with self._lock:
                if not self.wanted:
                    self.busy = False
                    return
                cve = self.wanted.pop(0)
            wait = NVD_GAP_SECONDS - (self.clock() - self._last)
            if wait > 0:
                self.sleeper(wait)
            self._last = self.clock()
            try:
                entries = parse_nvd(self.downloader(nvd_cve_url(cve)))
                for entry in entries:
                    self.store.put_nvd(entry, self._last)
                message = "" if entries else "The NVD has no record of %s yet." % cve
            except FeedError as problem:
                message = str(problem)
            self.done(cve, message)


def epss_text(score, percentile):
    """'12.3% chance of exploitation in the next 30 days (higher than 95% of CVEs)'."""
    if score is None:
        return "No EPSS score"
    return "%.1f%% chance of exploitation in the next 30 days (higher than %d%% of all CVEs)" % (
        score * 100, int(percentile * 100))


def links(cve, entry=None):
    q = urllib.parse.quote(cve)
    found = [("NVD", "https://nvd.nist.gov/vuln/detail/%s" % q), ("CVE.org", "https://www.cve.org/CVERecord?id=%s" % q),
             ("CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=%s" % q),
             ("EPSS", "https://api.first.org/data/v1/epss?cve=%s" % q)]
    for index, url in enumerate(re.findall(r"https?://[^\s;]+", (entry or {}).get("notes", ""))[:4]):
        if "nvd.nist.gov" not in url:
            found.append(("Vendor advisory" if index == 0 else "Advisory %d" % (index + 1), url))
    return found
