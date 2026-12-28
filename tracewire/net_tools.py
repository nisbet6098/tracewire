"""Tools: Windows' own network tools, web checks and Wi-Fi tools, run from a console inside Tracewire. No Qt code.

How a tool runs, and why:
- Only the tool you clicked runs. Its program comes from Windows' own System32 folder (so a look-alike ping.exe
  elsewhere on the PATH is never used) and your arguments go straight to it, with no shell in between, so typing
  "& del ..." or "; ..." cannot run anything else.
- Read-only, like the rest of Tracewire: options that change your network (ipconfig /release, route add, arp -d,
  netsh wlan connect, curl writing files...) are refused with a plain message. Run those in PowerShell if you
  really mean to.
- Port check and TLS certificate are done by Tracewire itself (no program needed), so they work the same everywhere
  and say plainly what they found.
"""

import datetime
import ipaddress
import os
import re
import socket
import ssl
import time

NETWORK, WEB, WIFI = "Network tools", "Web checks", "Wi-Fi tools"
CATEGORIES = {
    NETWORK: "Ping, trace and look up: Windows' own network tools, in a console",
    WEB: "Check a website: its HTTP headers, redirects and TLS certificate",
    WIFI: "Your Wi-Fi adapter, nearby networks and signal, read from Windows",
}
MAX_PORTS = 100
PORT_TIMEOUT = 1.5
HISTORY_KEEP = 20

# curl options that write files, upload, post or change the request: web checks only read
CURL_BLOCKED = ["-o", "-O", "--output", "--remote-name", "--remote-name-all", "--output-dir", "--create-dirs", "-T",
                "--upload-file", "-K", "--config", "-d", "--data", "--data-binary", "--data-raw", "--data-urlencode",
                "--json", "-F", "--form", "--form-string", "-X", "--request", "-c", "--cookie-jar", "-D",
                "--dump-header", "--trace", "--trace-ascii", "--libcurl", "--stderr", "--etag-save", "--hsts",
                "--alt-svc"]

# name, category, program (None = done by Tracewire), fixed first arguments, what it does, presets (label, arguments),
# blocked options (refused, because they change things)
TOOLS = [
    {"key": "ping", "name": "ping", "category": NETWORK, "program": "PING.EXE", "fixed": [],
     "about": "Is a host answering, and how fast? Add -t to keep going until you press Stop.",
     "presets": [("Google DNS", "8.8.8.8"), ("Cloudflare", "1.1.1.1"), ("Your router", "{gateway}"),
                 ("Non-stop", "-t 8.8.8.8"), ("20 pings", "-n 20 8.8.8.8")], "blocked": []},
    {"key": "tracert", "name": "tracert", "category": NETWORK, "program": "TRACERT.EXE", "fixed": [],
     "about": "Every router between you and a host, and how long each takes to answer.",
     "presets": [("To Google DNS", "-d 8.8.8.8"), ("To bbc.co.uk", "bbc.co.uk")], "blocked": []},
    {"key": "pathping", "name": "pathping", "category": NETWORK, "program": "PATHPING.EXE", "fixed": [],
     "about": "Like tracert, then measures loss at every hop (takes a few minutes).",
     "presets": [("To Google DNS", "-n 8.8.8.8"), ("Quicker", "-n -q 25 8.8.8.8")], "blocked": []},
    {"key": "nslookup", "name": "nslookup", "category": NETWORK, "program": "NSLOOKUP.EXE", "fixed": [],
     "about": "Look a name up in DNS: addresses, mail servers, text records.",
     "presets": [("Address", "bbc.co.uk"), ("Mail servers", "-type=MX ncsc.gov.uk"),
                 ("Text records", "-type=TXT ncsc.gov.uk"), ("Ask Cloudflare", "bbc.co.uk 1.1.1.1"),
                 ("Reverse", "8.8.8.8")], "blocked": []},
    {"key": "ipconfig", "name": "ipconfig", "category": NETWORK, "program": "IPCONFIG.EXE", "fixed": [],
     "about": "Your adapters, addresses, gateway and DNS servers.",
     "presets": [("Everything", "/all"), ("Short", ""), ("DNS cache", "/displaydns")],
     "blocked": ["/release", "/release6", "/renew", "/renew6", "/flushdns", "/registerdns", "/setclassid",
                 "/setclassid6"]},
    {"key": "netstat", "name": "netstat", "category": NETWORK, "program": "NETSTAT.EXE", "fixed": [],
     "about": "Connections and listening ports, with the program that owns each (-b needs administrator).",
     "presets": [("Connections", "-ano"), ("Listening", "-an -p TCP"), ("Statistics", "-s"), ("Routes", "-r")],
     "blocked": []},
    {"key": "arp", "name": "arp", "category": NETWORK, "program": "ARP.EXE", "fixed": [],
     "about": "Which device (MAC address) answers for each address on your network.",
     "presets": [("Table", "-a")], "blocked": ["-d", "-s"]},
    {"key": "route", "name": "route", "category": NETWORK, "program": "ROUTE.EXE", "fixed": [],
     "about": "The routing table: where traffic for each network goes.",
     "presets": [("Table", "print"), ("IPv4 only", "print -4")], "only_first": ["print"], "blocked": ["-f", "-p"]},
    {"key": "portcheck", "name": "Port check", "category": NETWORK, "program": None, "fixed": [],
     "about": "Can this computer open a TCP connection to a host on these ports? (up to %d ports)" % MAX_PORTS,
     "presets": [("Web", "bbc.co.uk 80,443"), ("Router admin", "{gateway} 80,443"),
                 ("Remote desktop", "{gateway} 3389"), ("Mail", "smtp.gmail.com 25,465,587")], "blocked": []},
    {"key": "curl_headers", "name": "HTTP headers", "category": WEB, "program": "curl.exe",
     "fixed": ["-sS", "-I", "--max-time", "15"],
     "about": "The headers a website sends back: status, server, security headers, cookies.",
     "presets": [("NCSC", "https://www.ncsc.gov.uk"), ("BBC", "https://www.bbc.co.uk")],
     "blocked": CURL_BLOCKED},
    {"key": "curl_redirects", "name": "Redirects", "category": WEB, "program": "curl.exe",
     "fixed": ["-sS", "-I", "-L", "--max-redirs", "10", "--max-time", "20"],
     "about": "Follow a link through every redirect and see where it really ends up.",
     "presets": [("http to https", "http://bbc.co.uk"), ("Short link", "https://bit.ly/")],
     "blocked": CURL_BLOCKED},
    {"key": "tls", "name": "TLS certificate", "category": WEB, "program": None, "fixed": [],
     "about": "A site's certificate: who it is for, who issued it, when it expires, the TLS version and cipher.",
     "presets": [("NCSC", "www.ncsc.gov.uk"), ("BBC", "www.bbc.co.uk"), ("Other port", "smtp.gmail.com 465")],
     "blocked": []},
    {"key": "wlan_interfaces", "name": "Current connection", "category": WIFI, "program": "NETSH.EXE",
     "fixed": ["wlan"], "about": "Your Wi-Fi adapter: network, signal %, channel, band, speed and security.",
     "presets": [("Show", "show interfaces")], "only_first": ["show"], "blocked": ["key=clear"]},
    {"key": "wlan_networks", "name": "Nearby networks", "category": WIFI, "program": "NETSH.EXE", "fixed": ["wlan"],
     "about": "Wi-Fi networks in range, with each access point's signal, channel and security.",
     "presets": [("With access points", "show networks mode=bssid"), ("Names only", "show networks")],
     "only_first": ["show"], "blocked": ["key=clear"]},
    {"key": "wlan_more", "name": "Wi-Fi details", "category": WIFI, "program": "NETSH.EXE", "fixed": ["wlan"],
     "about": "Saved networks, the adapter's driver and what it supports, and Windows' Wi-Fi report (administrator).",
     "presets": [("Saved networks", "show profiles"), ("Driver", "show drivers"), ("Settings", "show settings"),
                 ("Wi-Fi report", "show wlanreport")], "only_first": ["show"], "blocked": ["key=clear"]},
]
BY_KEY = {tool["key"]: tool for tool in TOOLS}


def tools_in(category):
    return [tool for tool in TOOLS if tool["category"] == category]


# ---------------------------------------------------------------------------------------------
# Building a command safely

class ToolRefused(Exception):
    """The arguments were not run: the message says why in plain English."""


def program_path(name, system_root=None, exists=os.path.exists):
    """The tool's full path in Windows' System32 folder (never whatever is first on the PATH)."""
    root = system_root or os.environ.get("SystemRoot") or r"C:\Windows"
    path = os.path.join(root, "System32", name)
    if not exists(path):
        raise ToolRefused("%s was not found in %s\\System32. It comes with Windows 10 and 11." % (name, root))
    return path


def split_arguments(text):
    """Arguments as typed -> a list, the Windows way: spaces separate, double quotes group words,
    backslashes stay as typed (C:\\path). Nothing else is special: there is no shell."""
    words, word, quoted, started = [], [], False, False
    for char in text or "":
        if char == '"':
            quoted = not quoted
            started = True
        elif char.isspace() and not quoted:
            if started:
                words.append("".join(word))
            word, started = [], False
        else:
            word.append(char)
            started = True
    if quoted:
        raise ToolRefused("The arguments could not be read. Check for an unclosed quote.")
    if started:
        words.append("".join(word))
    return words


CURL_WRITE_LETTERS = set("oOTKdFXcD")   # curl short options that write files, upload, post or change the request


def _blocked_option(tool, arg):
    """The blocked option this argument uses, or ''."""
    lowered = arg.lower()
    for blocked in tool["blocked"]:
        b = blocked.lower()
        if lowered == b or (b.startswith("--") and lowered.startswith(b + "=")) or (b.endswith("=clear") and b in lowered):
            return blocked
    if tool["program"] == "curl.exe" and arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
        letters = arg[1:]
        for position, letter in enumerate(letters):
            if letter in CURL_WRITE_LETTERS:
                return "-" + letter
            if not letter.isalpha():
                break                       # the rest is a value, like -m15
    return ""


def check_arguments(tool, args):
    """Refuse options that change things or send data. Returns the arguments unchanged when they are fine."""
    for arg in args:
        blocked = _blocked_option(tool, arg)
        if blocked:
            raise ToolRefused("%s %s changes things on this computer or sends data, so Tracewire does not run it "
                              "(Tracewire only reads). Run it in PowerShell if you really mean to."
                              % (tool["name"], blocked))
    only = tool.get("only_first")
    if only and (not args or args[0].lower() not in only):
        raise ToolRefused("Here %s only does: %s. Anything else could change settings, so use PowerShell for "
                          "that." % (" ".join([tool["program"].lower().replace(".exe", "")] + tool["fixed"]),
                                     ", ".join(only)))
    return args


def build_command(tool, text, gateway="", system_root=None, exists=os.path.exists):
    """(program path, [arguments]) for a tool that runs a Windows program. {gateway} is your router's address."""
    if tool["program"] is None:
        raise ToolRefused("%s is done by Tracewire itself." % tool["name"])
    args = check_arguments(tool, split_arguments(fill(text, gateway)))
    return program_path(tool["program"], system_root, exists), list(tool["fixed"]) + args


def fill(text, gateway=""):
    """Presets can say {gateway}: your router's address (or a placeholder to type over if it is not known)."""
    return str(text or "").replace("{gateway}", gateway or "192.168.1.1")


def display_command(tool, text, gateway=""):
    """What the console shows before the output: 'ping -n 20 8.8.8.8'."""
    if tool["program"] is None:
        return "%s %s" % (tool["name"].lower().replace(" ", "-"), fill(text, gateway))
    program = tool["program"].lower().replace(".exe", "")
    return " ".join([program] + tool["fixed"] + ([fill(text, gateway)] if text.strip() else []))


def console_encoding():
    """Windows console tools write in the OEM code page (850 in the UK), not UTF-8."""
    try:
        import ctypes
        return "cp%d" % ctypes.windll.kernel32.GetOEMCP()
    except (AttributeError, OSError, ImportError):
        return "utf-8"


def remember(history, text, keep=HISTORY_KEEP):
    """Recent commands for one tool, newest first, without repeats."""
    text = text.strip()
    if not text:
        return list(history)
    return ([text] + [item for item in history if item != text])[:keep]


# ---------------------------------------------------------------------------------------------
# Tools Tracewire does itself (run in a background thread by the page; write() prints a line)

_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")


def _host(text):
    host = text.strip().strip("[]")
    if not host or not _HOST_RE.match(host) or host.startswith("-"):
        raise ToolRefused("'%s' is not a host name or address." % text)
    return host


def parse_ports(text):
    """'80,443,8000-8010' -> [80, 443, 8000, ...]; at most MAX_PORTS."""
    ports = []
    for part in str(text or "").replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            low, _sep, high = part.partition("-")
            if not (low.isdigit() and high.isdigit()):
                raise ToolRefused("'%s' is not a port range like 8000-8010." % part)
            low, high = int(low), int(high)
            if low > high:
                low, high = high, low
            ports.extend(range(low, high + 1))
        elif part.isdigit():
            ports.append(int(part))
        else:
            raise ToolRefused("'%s' is not a port number." % part)
        if len(ports) > MAX_PORTS:
            raise ToolRefused("That is more than %d ports. Port check is for a few ports at a time." % MAX_PORTS)
    if not ports or any(port < 1 or port > 65535 for port in ports):
        raise ToolRefused("Give one or more ports between 1 and 65535, like 80,443 or 8000-8010.")
    return list(dict.fromkeys(ports))


def port_check(text, write, stopped=lambda: False, connect=None, resolve=None, timeout=PORT_TIMEOUT):
    """'host 80,443' -> one line per port: open, closed (refused) or no answer (filtered or down)."""
    parts = split_arguments(text)
    if len(parts) != 2:
        raise ToolRefused("Type a host and its ports, like: bbc.co.uk 80,443")
    host, ports = _host(parts[0]), parse_ports(parts[1])
    resolve = resolve or (lambda name: socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)[0][4][0])
    try:
        address = resolve(host)
    except (socket.gaierror, OSError) as problem:
        write("Could not find %s: %s" % (host, problem))
        return 1
    write("Checking %d port%s on %s%s" % (len(ports), "" if len(ports) == 1 else "s", host,
                                         "" if address == host else " (%s)" % address))
    connect = connect or (lambda addr, port: socket.create_connection((addr, port), timeout=timeout).close())
    found_open = 0
    for port in ports:
        if stopped():
            write("Stopped.")
            return 1
        started = time.time()
        try:
            connect(address, port)
            write("  %5d  open        (%d ms)" % (port, (time.time() - started) * 1000))
            found_open += 1
        except ConnectionRefusedError:
            write("  %5d  closed      (the host said no)" % port)
        except (socket.timeout, TimeoutError):
            write("  %5d  no answer   (filtered by a firewall, or nothing there)" % port)
        except OSError as problem:
            write("  %5d  error       (%s)" % (port, problem))
    write("%d of %d open." % (found_open, len(ports)))
    return 0


def _name(parts):
    return ", ".join("%s=%s" % (key, value) for entry in parts for key, value in entry) or "-"


def tls_check(text, write, stopped=lambda: False, fetch=None, today=None):
    """'host [port]' -> the certificate and connection details."""
    parts = split_arguments(text)
    if not 1 <= len(parts) <= 2:
        raise ToolRefused("Type a host, and a port if it is not 443: like ncsc.gov.uk or smtp.gmail.com 465")
    host = _host(parts[0].replace("https://", "").split("/")[0])
    port = parse_ports(parts[1])[0] if len(parts) == 2 else 443
    write("Connecting to %s port %d..." % (host, port))
    fetch = fetch or _fetch_certificate
    try:
        cert, version, cipher, verified, problem = fetch(host, port)
    except (OSError, ssl.SSLError) as error:
        write("Could not connect: %s" % error)
        return 1
    if not cert:
        write("The server sent no certificate.")
        return 1
    today = today or datetime.datetime.now(datetime.timezone.utc)
    names = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
    write("")
    write("Trusted by Windows:  %s" % ("yes" if verified else "NO: %s" % problem))
    if "notAfter" not in cert:
        write("SHA-256 fingerprint: %s" % cert.get("fingerprint", "-"))
        write("(This copy of Python cannot read the details of an untrusted certificate.)")
    else:
        expires = datetime.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), datetime.timezone.utc)
        starts = datetime.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), datetime.timezone.utc)
        left = (expires - today).days
        write("Issued to:           %s" % _name(cert.get("subject", ())))
        write("Issued by:           %s" % _name(cert.get("issuer", ())))
        write("Valid:               %s to %s" % (starts.strftime("%d %b %Y"), expires.strftime("%d %b %Y")))
        write("Expires in:          %s" % ("EXPIRED %d days ago" % -left if left < 0 else "%d days%s" % (
            left, "  (soon: renew it)" if left < 21 else "")))
    write("Names it covers:     %s%s" % (", ".join(names[:12]) or "-", " and %d more" % (len(names) - 12)
                                         if len(names) > 12 else ""))
    write("Serial number:       %s" % cert.get("serialNumber", "-"))
    write("TLS version:         %s%s" % (version or "-", "  (old: should be TLS 1.2 or 1.3)" if version in (
        "TLSv1", "TLSv1.1", "SSLv3") else ""))
    write("Cipher:              %s" % (cipher[0] if cipher else "-"))
    return 0


def _fetch_certificate(host, port, timeout=10):
    """(certificate dict, TLS version, cipher, trusted?, problem). Tries a verified connection first; if that fails,
    connects again without checking so the certificate can still be shown (and says why it is not trusted)."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                return tls.getpeercert(), tls.version(), tls.cipher(), True, ""
    except ssl.SSLCertVerificationError as error:
        problem = error.verify_message or str(error)
    unverified = ssl.create_default_context()
    unverified.check_hostname = False
    unverified.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with unverified.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            return _decode_der(der), tls.version(), tls.cipher(), False, problem


def _decode_der(der):
    """A certificate the system does not trust, decoded without extra packages where possible.
    Python's own helper first; then the cryptography package if it happens to be installed;
    otherwise just the fingerprint, so the check still says something useful."""
    import hashlib
    import tempfile
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is not None:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as handle:
            handle.write(pem)
            name = handle.name
        try:
            return decoder(name)
        except (ssl.SSLError, OSError, ValueError):
            pass
        finally:
            os.unlink(name)
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)

        def parts(name):
            return tuple(((attribute.oid._name, attribute.value),) for attribute in name)
        result = {"subject": parts(cert.subject), "issuer": parts(cert.issuer),
                  "notBefore": cert.not_valid_before_utc.strftime("%b %d %H:%M:%S %Y GMT"),
                  "notAfter": cert.not_valid_after_utc.strftime("%b %d %H:%M:%S %Y GMT"),
                  "serialNumber": "%X" % cert.serial_number}
        try:
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            result["subjectAltName"] = tuple(("DNS", n) for n in names.get_values_for_type(x509.DNSName))
        except x509.ExtensionNotFound:
            pass
        return result
    except Exception:
        return {"fingerprint": hashlib.sha256(der).hexdigest().upper()}


NATIVE = {"portcheck": port_check, "tls": tls_check}


def default_gateway(rows=None):
    """Your router's address from Windows' routing table ('route print -4'), or ''."""
    from . import netmap
    text = rows if rows is not None else netmap.run_command(["route", "print", "-4"], timeout=10)
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            try:
                ipaddress.ip_address(parts[2])
                return parts[2]
            except ValueError:
                continue
    return ""
