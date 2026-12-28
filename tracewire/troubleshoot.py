"""The Troubleshoot page's checks: pick a symptom, and Tracewire walks the path from this computer outwards,
step by step, saying what it found, what that means and what you could try. No Qt code in here.

Rules it keeps:
- Every step reports what it actually saw. There are no made-up confidence percentages.
- It never changes anything. Fixes are suggestions for you to try.
- Steps run in order from this computer outwards; the first step that fails is the most likely cause, because
  everything after it depends on it. Later steps still run, as they can show that an earlier failure was only a
  router that ignores pings.

What it contacts: your own router; 1.1.1.1 and 8.8.8.8 (Cloudflare and Google) for pings and DNS; www.google.com
for a real HTTPS check; Microsoft's own connection-test address (the one Windows itself uses) to spot Wi-Fi sign-in
pages; and, for "A website won't load", the site you type in.

"Internet is slow", "Wi-Fi keeps dropping" and "Calls or games are choppy" mostly read what Tracewire already
knows (the latency monitor and its history, saved speed tests), plus two things Windows reports: the Wi-Fi link
(netsh wlan show interfaces) and its own log of Wi-Fi disconnects (the WLAN-AutoConfig event log). They contact
nothing new.

Each check function takes an Env, so the tests can swap in pretend networks.
"""

import http.client
import ipaddress
import random
import re
import socket
import ssl
import struct
import time
from datetime import datetime, timezone

from . import latency, netmap

PASS, WARN, FAIL, INFO, SKIP = "pass", "warn", "fail", "info", "skip"
STATUS_TEXT = {PASS: "OK", WARN: "Check", FAIL: "Problem", INFO: "Info", SKIP: "Skipped"}

PUBLIC_DNS = ("1.1.1.1", "8.8.8.8")
TEST_NAMES = ("www.google.com", "www.cloudflare.com")
HTTPS_TEST_HOST = "www.google.com"
CAPTIVE_URL_HOST = "www.msftconnecttest.com"     # what Windows itself uses to spot sign-in pages
CAPTIVE_URL_PATH = "/connecttest.txt"
CAPTIVE_EXPECTED = "Microsoft Connect Test"
TIMEOUT = 4.0

SYMPTOMS = (  # (key, button text, one-line description)
    ("no_internet", "No internet / can't connect", "Nothing loads, or Windows says no internet."),
    ("website", "A website won't load", "One site fails while others work. Type its address."),
    ("slow", "Internet is slow", "Things load, but slowly. Uses latency, Wi-Fi, current use and your speed tests."),
    ("wifi_drops", "Wi-Fi keeps dropping", "The connection cuts out now and then. Reads Windows' own log of Wi-Fi "
                                           "disconnects over the last 24 hours."),
    ("choppy", "Calls or games are choppy", "Video calls freeze or games lag. Looks at jitter, lost pings and "
                                            "whether your upload is full."),
)
WIFI_EVENT_HOURS = 24
RATE_SECONDS = 3            # how long the "what is this computer using right now" reading takes


def step(name, status, found, meaning="", fixes=()):
    return {"name": name, "status": status, "found": found, "meaning": meaning, "fixes": list(fixes)}


# ---------------------------------------------------------------------------------------------
# The real network (tests replace these with pretend ones)

def build_dns_query(name, query_id=None, record_type=1):
    """A DNS question for `name` (A records by default), as bytes."""
    query_id = random.randint(0, 0xFFFF) if query_id is None else query_id
    header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)  # recursion desired, one question
    qname = b"".join(bytes([len(part)]) + part.encode("idna") for part in name.lower().rstrip(".").split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", record_type, 1)


def _skip_name(data, offset):
    while True:
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:  # a pointer to a name earlier in the message
            return offset + 2
        offset += 1 + length


def parse_dns_reply(data, query_id):
    """(rcode, [IPv4 addresses]) from a DNS reply. rcode 0 = fine, 3 = the name does not exist."""
    if len(data) < 12:
        raise ValueError("the reply was too short")
    reply_id, flags, questions, answers, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if reply_id != query_id:
        raise ValueError("the reply did not match the question")
    rcode = flags & 0x000F
    offset = 12
    for _ in range(questions):
        offset = _skip_name(data, offset) + 4
    addresses = []
    for _ in range(answers):
        offset = _skip_name(data, offset)
        record_type, _cls, _ttl, length = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        if record_type == 1 and length == 4:
            addresses.append(socket.inet_ntoa(data[offset:offset + 4]))
        offset += length
    return rcode, addresses


class Env:
    """How the checks reach the network. Each method returns plain values and never raises."""

    def local_address(self):
        return netmap.local_address()

    def local_info(self):
        try:
            return netmap.local_info()
        except Exception:
            return None

    def find_gateway(self, local_ip):
        try:
            return netmap.find_gateway(local_ip)
        except Exception:
            return ""

    def ping(self, address):
        return latency.ping(address)

    def tcp_connect(self, host, port):
        """(True, ms) or (False, reason)."""
        started = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=TIMEOUT):
                return True, (time.perf_counter() - started) * 1000
        except socket.timeout:
            return False, "no answer within %d seconds" % TIMEOUT
        except ConnectionRefusedError:
            return False, "the connection was refused"
        except OSError as problem:
            return False, str(problem)

    def resolve(self, name):
        """System DNS (whatever Windows is set to use). ([IPv4 addresses], error text)."""
        try:
            infos = socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)
            return sorted({info[4][0] for info in infos}), ""
        except socket.gaierror as problem:
            return [], str(problem)
        except OSError as problem:
            return [], str(problem)

    def dns_query(self, name, server):
        """Ask one DNS server directly. (rcode or None, [addresses], error text)."""
        query_id = random.randint(0, 0xFFFF)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(TIMEOUT / 2)
        try:
            sock.sendto(build_dns_query(name, query_id), (server, 53))
            data, _ = sock.recvfrom(2048)
            rcode, addresses = parse_dns_reply(data, query_id)
            return rcode, addresses, ""
        except socket.timeout:
            return None, [], "no answer"
        except (OSError, ValueError, struct.error, IndexError) as problem:
            return None, [], str(problem)
        finally:
            sock.close()

    def tls_check(self, host, address=None):
        """Connect with HTTPS and check the certificate as a browser would.
        (True, {"issuer", "expires"}) or (False, reason)."""
        context = ssl.create_default_context()
        try:
            with socket.create_connection((address or host, 443), timeout=TIMEOUT) as raw:
                with context.wrap_socket(raw, server_hostname=host) as secure:
                    cert = secure.getpeercert() or {}
            issuer = dict(item[0] for item in cert.get("issuer", ()) if item)
            return True, {"issuer": issuer.get("organizationName") or issuer.get("commonName") or "unknown",
                          "expires": cert.get("notAfter", "")}
        except ssl.SSLCertVerificationError as problem:
            return False, "certificate problem: %s" % (problem.verify_message or problem)
        except ssl.SSLError as problem:
            return False, "the secure connection failed: %s" % problem
        except socket.timeout:
            return False, "no answer within %d seconds" % TIMEOUT
        except OSError as problem:
            return False, str(problem)

    def http_get(self, host, path="/", secure=True):
        """(status code, first 300 characters of the body) or (None, reason)."""
        connection_class = http.client.HTTPSConnection if secure else http.client.HTTPConnection
        connection = connection_class(host, timeout=TIMEOUT)
        try:
            connection.request("GET", path, headers={"User-Agent": "Tracewire troubleshooter",
                                                     "Connection": "close"})
            response = connection.getresponse()
            body = response.read(300).decode("utf-8", "replace")
            return response.status, body
        except Exception as problem:
            return None, str(problem)
        finally:
            connection.close()


def _pings(env, address, count=3):
    """Replies in ms (None for lost) from `count` pings."""
    return [env.ping(address) for _ in range(count)]


def _ping_text(results):
    got = [value for value in results if value is not None]
    if not got:
        return "no replies to %d pings" % len(results)
    return "%d of %d replies, typically %s" % (len(got), len(results), latency.ms_text(sorted(got)[len(got) // 2]))


def _blocked_answer(addresses):
    """True if every address is one that filters use to block a site (0.0.0.0, 127.x, ::)."""
    return bool(addresses) and all(a == "0.0.0.0" or a.startswith("127.") for a in addresses)


# ---------------------------------------------------------------------------------------------
# Symptom: no internet

def check_no_internet(env, say=lambda text: None):
    steps = []

    say("Checking this computer's network address")
    address = env.local_address()
    info = env.local_info()
    if not address:
        steps.append(step(
            "This computer's connection", FAIL, "This computer has no network route to the internet.",
            "It is not connected to any network, or the adapter is switched off.",
            ["Check Wi-Fi is on and connected (and Aeroplane mode is off), or that the cable is plugged in.",
             "In Settings > Network & internet, check the adapter is enabled.",
             "Restart the computer if the adapter has stopped responding."]))
        return steps
    if address.startswith("169.254."):
        steps.append(step(
            "This computer's connection", FAIL,
            "This computer gave itself the address %s." % address,
            "Windows does that when the router does not hand out an address (DHCP), so nothing beyond this "
            "computer can be reached.",
            ["Disconnect and reconnect to the network.",
             "In a terminal: ipconfig /release then ipconfig /renew.",
             "Restart the router, and check its DHCP server is switched on."]))
        return steps
    adapter = (info or {}).get("interface") or "the network adapter"
    steps.append(step("This computer's connection", PASS,
                      "Connected as %s on %s." % (address, adapter)))

    say("Checking your router")
    gateway = env.find_gateway(address)
    if not gateway:
        steps.append(step(
            "Your router", FAIL, "Windows has no default gateway (router) for this connection.",
            "Without a gateway, nothing outside your own network can be reached.",
            ["Reconnect to the network so the router can send its settings again.",
             "If you set a fixed address yourself, check the gateway is filled in."]))
        return steps
    router_pings = _pings(env, gateway)
    router_ok = any(value is not None for value in router_pings)
    steps.append(step(
        "Your router", PASS if router_ok else WARN,
        "%s: %s." % (gateway, _ping_text(router_pings)),
        "" if router_ok else "Your router did not answer. Some routers ignore pings on purpose; the next steps show "
                             "whether traffic still gets through it.",
        [] if router_ok else ["If the next steps fail too, restart the router.",
                              "On Wi-Fi, move closer to it, or try a cable."]))

    say("Checking the internet by address")
    internet = {target: _pings(env, target) for target in PUBLIC_DNS}
    pinged = any(value is not None for results in internet.values() for value in results)
    tcp_ok, tcp_detail = env.tcp_connect(PUBLIC_DNS[0], 443)
    reached = pinged or tcp_ok
    found = "; ".join("%s: %s" % (target, _ping_text(results)) for target, results in internet.items())
    found += "; a connection to %s on port 443 %s." % (
        PUBLIC_DNS[0], "worked (%s)" % latency.ms_text(tcp_detail) if tcp_ok else "failed: %s" % tcp_detail)
    if reached:
        steps.append(step("The internet (by address)", PASS, found))
        if not router_ok:
            steps[-1]["meaning"] = "Traffic gets through your router, so it simply ignores pings. That is fine."
            steps[-2]["status"] = INFO
            steps[-2]["fixes"] = []
    else:
        steps.append(step(
            "The internet (by address)", FAIL, found,
            "Nothing on the internet can be reached, even by address. The link between your router and your "
            "provider is down, or something on this computer is blocking all traffic.",
            ["Check your router's internet light, or its status page.",
             "Restart the router (and the fibre box/ONT if you have one), then wait two minutes.",
             "Check your provider's service status page or app for an outage in your area.",
             "If other devices at home work, check this computer's firewall or VPN."]))

    say("Checking name lookups (DNS)")
    system = {name: env.resolve(name) for name in TEST_NAMES}
    system_ok = any(addresses for addresses, _error in system.values())
    direct = env.dns_query(TEST_NAMES[0], PUBLIC_DNS[0])
    direct_ok = direct[0] == 0 and bool(direct[1])
    found = "Your usual DNS: %s. Asking Cloudflare (1.1.1.1) directly: %s." % (
        "working" if system_ok else "failed (%s)" % next(iter(system.values()))[1],
        "working" if direct_ok else "failed (%s)" % (direct[2] or "no answer"))
    if system_ok:
        steps.append(step("Name lookups (DNS)", PASS, found))
    elif direct_ok:
        steps.append(step(
            "Name lookups (DNS)", FAIL, found,
            "The internet works, but the DNS server this computer uses (usually your router or provider) is not "
            "answering. Sites will not load by name.",
            ["Restart the router, which often clears a stuck DNS service.",
             "In a terminal: ipconfig /flushdns.",
             "Set a public DNS server (such as 1.1.1.1 and 8.8.8.8) on this computer or on the router."]))
    else:
        steps.append(step(
            "Name lookups (DNS)", FAIL if reached else SKIP, found,
            "No DNS server can be reached." if reached else "Skipped in effect: nothing on the internet is reachable.",
            ["Check whether a firewall, VPN or filter blocks DNS (port 53)."] if reached else []))

    say("Checking a real secure (HTTPS) connection")
    tls_ok, tls_detail = env.tls_check(HTTPS_TEST_HOST)
    if tls_ok:
        steps.append(step("A secure website (HTTPS)", PASS,
                          "%s answered securely (certificate from %s)." % (HTTPS_TEST_HOST, tls_detail["issuer"])))
    else:
        cert = "certificate" in str(tls_detail)
        steps.append(step(
            "A secure website (HTTPS)", FAIL if system_ok and reached else SKIP,
            "%s: %s." % (HTTPS_TEST_HOST, tls_detail),
            ("A certificate error on a site this common usually means a Wi-Fi sign-in page is catching traffic, this "
             "computer's clock is wrong, or security software is inspecting HTTPS." if cert else
             "Names resolve but secure connections fail, which points to a firewall, proxy or VPN.")
            if system_ok and reached else "Skipped in effect: an earlier step failed.",
            (["Check the date and time on this computer are right.",
              "If you are on public or hotel Wi-Fi, open a browser to finish signing in.",
              "Check antivirus 'web shield' or 'HTTPS scanning' settings."] if cert else
             ["Check any VPN, proxy (Settings > Network & internet > Proxy) or firewall."])
            if system_ok and reached else []))

    say("Checking for a Wi-Fi sign-in page")
    status, body = env.http_get(CAPTIVE_URL_HOST, CAPTIVE_URL_PATH, secure=False)
    if status == 200 and CAPTIVE_EXPECTED in (body or ""):
        steps.append(step("Wi-Fi sign-in page", PASS, "No sign-in page is in the way."))
    elif status is None:
        steps.append(step("Wi-Fi sign-in page", INFO if not reached else WARN,
                          "Microsoft's connection test did not answer: %s." % body,
                          "This is the test Windows itself uses to decide whether you have internet."))
    else:
        steps.append(step(
            "Wi-Fi sign-in page", FAIL,
            "Microsoft's connection test returned something else (status %s)." % status,
            "Something answered in its place, which is what Wi-Fi sign-in pages (hotels, cafes, trains) do.",
            ["Open a browser and go to any http:// address (for example http://neverssl.com) to bring up the sign-in "
             "page, then accept or log in."]))
    return steps


# ---------------------------------------------------------------------------------------------
# Symptom: one website will not load

def clean_site(text):
    """'https://www.example.com/page' -> 'www.example.com'. Returns (host, problem)."""
    text = (text or "").strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    host = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in host:
        host = host.rsplit("@", 1)[1]
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    host = host.strip().rstrip(".").lower()
    if not host:
        return "", "Type the website's address, for example bbc.co.uk."
    address, problem = latency.valid_target(host)
    if problem or "." not in host:
        return "", "That does not look like a website address."
    return address, ""


def check_website(env, site, say=lambda text: None):
    host, problem = clean_site(site)
    if problem:
        return [step("The address", FAIL, problem)]
    steps = []
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    addresses = [host]
    if not is_ip:
        say("Looking up %s" % host)
        addresses, error = env.resolve(host)
        rcode, direct_addresses, direct_error = env.dns_query(host, PUBLIC_DNS[0])
        direct_text = ("does not exist" if rcode == 3 else ", ".join(direct_addresses) if direct_addresses
                       else "no answer (%s)" % (direct_error or "empty"))
        found = "Your usual DNS: %s. Cloudflare (1.1.1.1) directly: %s." % (
            ", ".join(addresses) if addresses else "failed (%s)" % error, direct_text)
        if _blocked_answer(addresses) and direct_addresses and not _blocked_answer(direct_addresses):
            steps.append(step(
                "Looking up the name (DNS)", FAIL, found,
                "Your usual DNS answers with a 'blocked' address, while a public DNS server gives a real one. A "
                "filter is blocking this site: your provider's (such as BT Web Protect or Parental Controls), a "
                "Pi-hole or AdGuard, or this computer's hosts file.",
                ["Check your provider's web protection or parental controls settings.",
                 "If you run Pi-hole or AdGuard, check its query log and allow the site if it is safe.",
                 "Check C:\\Windows\\System32\\drivers\\etc\\hosts for a line with this name."]))
            return steps
        if not addresses and rcode == 3:
            steps.append(step(
                "Looking up the name (DNS)", FAIL, found,
                "This name does not exist anywhere, so it is most likely mistyped (or the site's domain has expired).",
                ["Check the spelling of the address."]))
            return steps
        if not addresses and direct_addresses:
            steps.append(step(
                "Looking up the name (DNS)", FAIL, found,
                "Public DNS knows this name, but your usual DNS server could not look it up.",
                ["Restart the router, or in a terminal run ipconfig /flushdns.",
                 "Set a public DNS server (1.1.1.1 and 8.8.8.8) on this computer or the router."]))
            return steps
        if not addresses:
            steps.append(step(
                "Looking up the name (DNS)", FAIL, found,
                "No DNS server could look the name up. Check whether other sites load: if not, use "
                "'No internet / can't connect'.", []))
            return steps
        status = PASS
        meaning = ""
        if direct_addresses and not set(addresses) & set(direct_addresses):
            status = INFO
            meaning = ("Your DNS and Cloudflare gave different addresses. Big sites often do this on purpose "
                       "(nearby servers), so it only matters if the next steps fail.")
        steps.append(step("Looking up the name (DNS)", status, found, meaning))

    target = addresses[0]
    say("Connecting to %s" % host)
    https_ok, https_detail = env.tcp_connect(target, 443)
    http_ok, http_detail = (True, None) if https_ok else env.tcp_connect(target, 80)
    if https_ok:
        steps.append(step("Connecting to the site", PASS,
                          "%s answered on port 443 (HTTPS) in %s." % (target, latency.ms_text(https_detail))))
    elif http_ok:
        steps.append(step("Connecting to the site", WARN,
                          "%s does not answer on port 443 (%s), but does on port 80 (plain HTTP)."
                          % (target, https_detail),
                          "The site only offers unencrypted HTTP, or its secure service is down.",
                          ["Try the http:// address, but avoid typing passwords there."]))
    else:
        steps.append(step(
            "Connecting to the site", FAIL,
            "%s did not accept a connection: port 443 %s; port 80 %s." % (target, https_detail, http_detail),
            "The name is fine, but the site's server is not answering, or something between you blocks it.",
            ["Wait a few minutes and try again: the site may be down for everyone.",
             "Try from your phone on mobile data: if it works there, something on your network blocks it (a "
             "firewall, filter or VPN).",
             "Check this computer's firewall or VPN."]))
        return steps

    if not https_ok:
        return steps
    say("Checking %s's certificate" % host)
    tls_ok, tls_detail = env.tls_check(host, None if is_ip else target)
    if tls_ok:
        steps.append(step("The site's certificate", PASS,
                          "Valid certificate from %s (expires %s)." % (tls_detail["issuer"], tls_detail["expires"])))
    else:
        steps.append(step(
            "The site's certificate", FAIL, "%s." % tls_detail,
            "The secure connection could not be trusted. Either the site's certificate is broken (expired, or "
            "for a different name), this computer's clock is wrong, or security software or a proxy is "
            "inspecting HTTPS.",
            ["Check the date and time on this computer.",
             "Check whether other HTTPS sites work: if they all fail, look at antivirus 'HTTPS scanning' or a proxy.",
             "If only this site fails, the problem is on its side; do not click past browser warnings on sites "
             "where you log in or pay."]))
        return steps

    say("Asking %s for its page" % host)
    status, body = env.http_get(host, "/", secure=True)
    if status is None:
        steps.append(step("The site's response", FAIL, "No response: %s." % body,
                          "The connection opened but the site did not send a page.",
                          ["Try again in a few minutes; the site may be overloaded."]))
    elif status < 400:
        steps.append(step("The site's response", PASS,
                          "The site answered with status %d (%s)." % (status, "fine" if status < 300 else "a redirect"),
                          "Everything up to the site works from here. If your browser still fails, try a private "
                          "window, clear that site's cookies and cache, or turn off browser extensions.",
                          []))
    elif status in (401, 403):
        steps.append(step("The site's response", WARN,
                          "The site refused the request with status %d." % status,
                          "The site is up but refusing this request. Some sites block anything that is not a full "
                          "browser, so this may still work in yours; if not, the site may be blocking your network "
                          "or country, or a VPN.",
                          ["Try in your browser; if it fails there too, try without a VPN."]))
    elif status == 429:
        steps.append(step("The site's response", WARN, "The site answered 'too many requests' (429).",
                          "The site is limiting requests from your address.", ["Wait a while and try again."]))
    elif status >= 500:
        steps.append(step("The site's response", FAIL, "The site answered with an error (status %d)." % status,
                          "The site itself has a problem. Nothing on your side can fix it.",
                          ["Try again later."]))
    else:
        steps.append(step("The site's response", WARN, "The site answered with status %d." % status,
                          "The site is up but did not return the page normally.", []))
    return steps


# ---------------------------------------------------------------------------------------------
# Reading Windows: the Wi-Fi link and its disconnect log

def parse_wlan(text):
    """The first connected interface from 'netsh wlan show interfaces', as {lower-case field: value}, or {}."""
    interfaces, current = [], {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "name" and current:
            interfaces.append(current)
            current = {}
        current[key] = value
    if current:
        interfaces.append(current)
    for interface in interfaces:
        if interface.get("state", "").lower() == "connected":
            return interface
    return {}


def _number(text):
    match = re.search(r"[\d.]+", text or "")
    try:
        return float(match.group(0)) if match else None
    except ValueError:
        return None


_EXPECTED_REASONS = ("by the user", "sleep", "power", "turned off", "radio is off", "being removed", "shutdown")


def parse_wlan_events(text):
    """Disconnect events from 'wevtutil qe ... /f:text': [(local datetime, reason)], newest first as given."""
    events = []
    for block in text.split("Event[")[1:]:
        when = re.search(r"Date:\s*(\S+)", block)
        reason = re.search(r"Reason:\s*(.+)", block)
        moment = None
        if when:
            stamp = when.group(1).rstrip("Z")
            try:
                moment = datetime.fromisoformat(stamp[:26]).replace(tzinfo=timezone.utc).astimezone().replace(tzinfo=None)
            except ValueError:
                moment = None
        events.append((moment, reason.group(1).strip() if reason else "No reason given"))
    return events


def expected_disconnect(reason):
    """True for disconnects that are normal: you switched off, or the computer went to sleep."""
    lower = reason.lower()
    return any(word in lower for word in _EXPECTED_REASONS)


def _env_wlan_info(self):
    if not netmap.IS_WINDOWS:
        return {}
    return parse_wlan(netmap.run_command(["netsh", "wlan", "show", "interfaces"]) or "")


def _env_wlan_disconnects(self, hours=WIFI_EVENT_HOURS):
    """([(time, reason)], error text). Reading this log does not need administrator rights."""
    if not netmap.IS_WINDOWS:
        return [], "Only available on Windows."
    query = "/q:*[System[(EventID=8003) and TimeCreated[timediff(@SystemTime) <= %d]]]" % (hours * 3600 * 1000)
    output = netmap.run_command(["wevtutil", "qe", "Microsoft-Windows-WLAN-AutoConfig/Operational", query,
                                 "/f:text", "/c:200", "/rd:true"], timeout=20) or ""
    if "Access is denied" in output:
        return [], "Windows did not allow Tracewire to read its Wi-Fi log."
    return parse_wlan_events(output), ""


def _env_rate(self, seconds=RATE_SECONDS):
    """(download, upload) in bytes per second that this computer is using right now."""
    import psutil
    first = psutil.net_io_counters()
    time.sleep(seconds)
    second = psutil.net_io_counters()
    return ((second.bytes_recv - first.bytes_recv) / seconds, (second.bytes_sent - first.bytes_sent) / seconds)


def _env_speed_tests(self):
    from . import speedtest
    return speedtest.load_history()


Env.wlan_info = _env_wlan_info
Env.wlan_disconnects = _env_wlan_disconnects
Env.rate = _env_rate
Env.speed_tests = _env_speed_tests


def mbps(bytes_per_second):
    return bytes_per_second * 8 / 1_000_000


def mbps_text(bytes_per_second):
    value = mbps(bytes_per_second)
    return "%.1f Mbps" % value if value < 10 else "%d Mbps" % round(value)


# ---------------------------------------------------------------------------------------------
# Evidence shared by the slow / Wi-Fi / choppy checks

_LEVEL_STATUS = {"ok": PASS, "note": INFO, "warn": WARN, "bad": FAIL, "waiting": INFO}


def step_latency_now(monitor):
    if monitor is None:
        return step("Latency right now", SKIP, "The latency monitor is not available.")
    level, headline, detail = monitor.verdict()
    item = step("Latency right now", _LEVEL_STATUS.get(level, INFO), headline + ".", detail)
    if level in ("warn", "bad"):
        item["fixes"] = ["Open the Latency page to see where the slowdown starts and when it began."]
    return item


def _target_summaries(monitor, seconds):
    """(router summary or None, best internet summary or None) over the last `seconds` of saved minutes."""
    targets, summaries = monitor.range_summaries(seconds)
    router = next((summaries.get(t["key"]) for t in targets if t["kind"] == "router"), None)
    internet = [summaries.get(t["key"]) for t in targets if t["kind"] == "internet"]
    internet = [s for s in internet if s and s["count"]]
    best = min(internet, key=lambda s: (s["lost_pct"], s["median"] or 1e9)) if internet else None
    return router, best


def _summary_text(summary):
    if not summary or not summary["count"]:
        return "no data"
    if not summary["replies"]:
        return "no replies"
    return "typically %s (worst %s), %s lost" % (
        latency.ms_text(summary["median"]), latency.ms_text(summary["worst"]),
        "%.1f%%" % summary["lost_pct"] if summary["lost_pct"] < 10 else "%d%%" % round(summary["lost_pct"]))


def step_latency_hour(monitor):
    if monitor is None:
        return step("The last hour", SKIP, "The latency monitor is not available.")
    router, internet = _target_summaries(monitor, 3600)
    if not router and not internet:
        return step("The last hour", INFO, "Not enough saved latency yet.",
                    "Tracewire saves latency every minute while it runs; check again later.")
    found = "Your router: %s. The internet: %s." % (_summary_text(router), _summary_text(internet))
    worst_lost = max((s["lost_pct"] for s in (router, internet) if s and s["count"]), default=0)
    slow_internet = internet and internet["median"] is not None and internet["median"] > 100
    if worst_lost >= 2 or slow_internet:
        local = router and router["count"] and router["lost_pct"] >= 0.5 * worst_lost and worst_lost >= 2
        return step("The last hour", WARN, found,
                    ("Pings were lost on the way to your own router too, so the trouble is local (Wi-Fi or the router)."
                     if local else
                     "Your own network was fine, but the internet was slow or lossy, which points to your provider."),
                    ["The Latency page's 1 hour and 24 hours views show exactly when it happened."])
    return step("The last hour", PASS, found)


def step_wifi_link(env, wifi_only=False):
    info = env.wlan_info()
    if not info:
        return step("Wi-Fi link", SKIP if wifi_only else INFO,
                    "This computer is not connected over Wi-Fi (or Windows did not say).",
                    "On a cable, Wi-Fi cannot be the cause." if not wifi_only else "")
    signal = _number(info.get("signal"))
    receive = _number(info.get("receive rate (mbps)"))
    band = info.get("band", "")
    found = "%s on %s, channel %s, signal %s, link speed %s / %s Mbps (%s)." % (
        info.get("ssid", "your network"), band or "an unknown band", info.get("channel", "?"),
        info.get("signal", "?"), info.get("receive rate (mbps)", "?"), info.get("transmit rate (mbps)", "?"),
        info.get("radio type", "Wi-Fi"))
    if signal is not None and signal < 40:
        return step("Wi-Fi link", FAIL, found, "The signal is weak, which makes Wi-Fi slow and unreliable.",
                    ["Move closer to the access point, or move it somewhere more open and higher up.",
                     "Add an access point (or a mesh unit) nearer to where you work.",
                     "Use a cable for this computer if it stays in one place."])
    if signal is not None and signal < 60 or receive is not None and receive < 50:
        return step("Wi-Fi link", WARN, found, "The link works, but the signal or link speed is on the low side.",
                    ["Move closer to the access point, or check for walls, metal and microwaves in between.",
                     "If you have several access points, check this computer is on the nearest one."])
    item = step("Wi-Fi link", PASS, found)
    if "2.4" in band:
        item["status"] = INFO
        item["meaning"] = ("2.4 GHz reaches further but is slower and busier than 5 GHz. If your access point "
                           "offers 5 GHz, use it where the signal is good.")
    return item


def step_usage_now(env, tests, say):
    say("Measuring what this computer is using right now")
    down, up = env.rate()
    found = "This computer is using %s down and %s up right now." % (mbps_text(down), mbps_text(up))
    last = tests[-1] if tests else None
    if last:
        try:
            full_down, full_up = float(last["download"]), float(last["upload"])
        except (KeyError, TypeError, ValueError):
            full_down = full_up = 0
        if full_down and down > 0.5 * full_down or full_up and up > 0.7 * full_up:
            return step("What this computer is using now", WARN, found,
                        "That is a large share of your connection (your last speed test: %s down, %s up), so "
                        "everything else has to share what is left." % (mbps_text(full_down), mbps_text(full_up)),
                        ["Check the Traffic page (with capture on) to see which program is using it.",
                         "Pause big downloads, cloud backups or game updates while you need the connection."])
    item = step("What this computer is using now", PASS, found)
    if mbps(down) > 5 or mbps(up) > 2:
        item["status"] = INFO
        item["meaning"] = "Something is busy, but not enough to fill your connection on its own."
    item["meaning"] = (item["meaning"] + " " if item["meaning"] else "") + \
        "Other devices at home share the same connection; Tracewire only sees this computer."
    return item


def step_speed_tests(tests):
    usable = []
    for test in tests:
        try:
            usable.append((datetime.fromisoformat(test["time"]), float(test["download"]), float(test["upload"]),
                           float(test.get("ping_ms", 0))))
        except (KeyError, TypeError, ValueError):
            continue
    if not usable:
        return step("Your speed tests", INFO, "No speed tests saved yet.",
                    "A speed test shows whether you are getting the speed you pay for.",
                    ["Run one on the Speed Test page now, and again when things feel slow, to compare."])
    when, down, up, ping = usable[-1]
    found = "Latest (%s): %s down, %s up, %.0f ms." % (when.strftime("%d %b %H:%M"), mbps_text(down),
                                                        mbps_text(up), ping)
    earlier = sorted(d for _w, d, _u, _p in usable[:-1])
    if len(earlier) >= 2:
        usual = earlier[len(earlier) // 2]
        found += " Your usual download is about %s." % mbps_text(usual)
        if down < 0.6 * usual:
            return step("Your speed tests", WARN, found,
                        "Your latest test was well below your usual speed.",
                        ["Run another test now, ideally on a cable, to see if it is still slow.",
                         "If tests stay low on a cable, contact your provider with the results."])
    item = step("Your speed tests", PASS, found)
    age_days = (datetime.now() - when).days
    if age_days >= 7:
        item["status"] = INFO
        item["meaning"] = "That test is %d days old; run a new one to see how things are now." % age_days
    return item


def step_disconnects(env):
    events, error = env.wlan_disconnects()
    if error:
        return step("Wi-Fi disconnects (last 24 hours)", INFO, error)
    unexpected = [(when, reason) for when, reason in events if not expected_disconnect(reason)]
    expected = len(events) - len(unexpected)
    found = "Windows logged %d Wi-Fi disconnect%s in the last %d hours" % (
        len(events), "" if len(events) == 1 else "s", WIFI_EVENT_HOURS)
    if expected:
        found += " (%d when you disconnected or the computer slept)" % expected
    found += "."
    if unexpected:
        reasons = {}
        for _when, reason in unexpected:
            reasons[reason] = reasons.get(reason, 0) + 1
        latest = ", ".join(when.strftime("%H:%M") if when and when.date() == datetime.now().date()
                           else (when.strftime("%d %b %H:%M") if when else "?") for when, _r in unexpected[:5])
        found += " Unexpected: %d (newest first: %s). Reasons: %s." % (
            len(unexpected), latest, "; ".join("%s (%d)" % (r.rstrip("."), n) for r, n in
                                              sorted(reasons.items(), key=lambda x: -x[1])[:3]))
    if len(unexpected) >= 3:
        return step("Wi-Fi disconnects (last 24 hours)", FAIL, found,
                    "Wi-Fi dropped on its own several times.",
                    ["Update the Wi-Fi driver from your laptop maker's support site.",
                     "In the adapter's Advanced settings, lower Roaming Aggressiveness and turn off Multi-Channel "
                     "Concurrent; in Power Options set Wireless Adapter Settings to Maximum Performance.",
                     "On the access point, try a fixed channel (and 20 or 40 MHz width on 2.4 GHz), and check its "
                     "logs for this computer being disconnected.",
                     "If you have several access points, check they are not handing this computer back and forth."])
    if unexpected:
        return step("Wi-Fi disconnects (last 24 hours)", WARN, found,
                    "A drop or two can happen (for example while moving between rooms); more points to a problem.")
    return step("Wi-Fi disconnects (last 24 hours)", PASS, found)


def step_jitter(monitor):
    if monitor is None:
        return step("Jitter and lost pings", SKIP, "The latency monitor is not available.")
    tracker = monitor.tracker
    router = next((t for t in tracker.targets if t["kind"] == "router"), None)
    internet = [t for t in tracker.targets if t["kind"] == "internet"]
    summaries = [tracker.summary(t["key"]) for t in internet]
    summaries = [s for s in summaries if s["count"]]
    if not summaries:
        return step("Jitter and lost pings", INFO, "Not enough measurements yet; wait a minute and run this again.")
    best = min(summaries, key=lambda s: (s["lost_pct"], s["jitter"] or 0))
    router_summary = tracker.summary(router["key"]) if router else None
    found = "To the internet over the last 10 minutes: typically %s, jitter %s, %s lost." % (
        latency.ms_text(best["median"]), latency.ms_text(best["jitter"]) if best["jitter"] is not None else "-",
        "%.1f%%" % best["lost_pct"])
    if router_summary and router_summary["count"]:
        found += " To your router: jitter %s, %.1f%% lost." % (
            latency.ms_text(router_summary["jitter"]) if router_summary["jitter"] is not None else "-",
            router_summary["lost_pct"])
    measured_minutes = best["count"] * latency.INTERVAL_SECONDS / 60
    short = measured_minutes < 5
    if short:
        found += " Only about %d minute%s measured so far." % (max(1, round(measured_minutes)),
                                                               "" if round(measured_minutes) == 1 else "s")
    lost_count = best["count"] - best["replies"]
    problems = []
    if lost_count >= latency.MIN_LOST_PINGS and best["lost_pct"] >= 1:
        problems.append("pings are being lost (calls need under 1%)")
    if best["jitter"] is not None and best["jitter"] > 30:
        problems.append("jitter is high (calls and games want under 30 ms)")
    if best["median"] is not None and best["median"] > 100:
        problems.append("the internet is far away in time (over 100 ms)")
    if not problems:
        item = step("Jitter and lost pings", PASS, found)
        if lost_count == 1:
            item["meaning"] = "One ping went unanswered, which on its own is just a blip."
        if short:
            item["status"] = INFO
            item["meaning"] = (item["meaning"] + " " if item["meaning"] else "") + \
                "Run this again after a few more minutes for a fuller picture."
        return item
    local = router_summary and router_summary["count"] and (
        router_summary["lost_pct"] >= 0.5 * best["lost_pct"] > 0 or
        (router_summary["jitter"] or 0) >= 0.5 * (best["jitter"] or 1e9))
    serious = (best["lost_pct"] >= 3 or (best["jitter"] or 0) > 60) and not short
    return step("Jitter and lost pings", FAIL if serious else WARN,
                found, "Bad for real-time traffic: %s. %s" % (
                    "; ".join(problems),
                    "Your router link shows it too, so it starts locally (often Wi-Fi)." if local else
                    "Your router link is fine, so it starts beyond your network."),
                ["Use a cable for calls and games if you can." if local else
                 "If it lasts, report it to your provider with the Latency page's 24 hours view.",
                 "Pause big uploads and downloads during calls."])


# ---------------------------------------------------------------------------------------------
# Symptoms built from that evidence

def check_slow(env, monitor, say=lambda text: None):
    say("Reading the latency monitor")
    steps = [step_latency_now(monitor), step_latency_hour(monitor)]
    say("Reading the Wi-Fi link")
    steps.append(step_wifi_link(env))
    tests = env.speed_tests()
    steps.append(step_usage_now(env, tests, say))
    steps.append(step_speed_tests(tests))
    return steps


def check_wifi_drops(env, monitor, say=lambda text: None):
    say("Reading the Wi-Fi link")
    link = step_wifi_link(env, wifi_only=True)
    if link["status"] == SKIP:
        link["status"] = INFO
        link["meaning"] = "Wi-Fi checks only apply when this computer uses Wi-Fi."
        return [link]
    steps = [link]
    say("Reading Windows' Wi-Fi log")
    steps.append(step_disconnects(env))
    say("Reading the latency monitor")
    steps.append(step_latency_hour(monitor))
    steps.append(step_latency_now(monitor))
    return steps


def check_choppy(env, monitor, say=lambda text: None):
    say("Reading jitter and lost pings")
    steps = [step_jitter(monitor), step_latency_now(monitor)]
    if steps[1]["status"] == INFO and "power saving" in steps[1]["found"].lower():
        steps[1]["meaning"] = ("Calls send packets many times a second, which keeps the Wi-Fi radio awake, so power "
                               "saving rarely affects them; it can add a delay to the first moments of a call.")
    tests = env.speed_tests()
    steps.append(step_usage_now(env, tests, say))
    say("Reading the Wi-Fi link")
    steps.append(step_wifi_link(env))
    return steps


# ---------------------------------------------------------------------------------------------
# Putting it together

def _in_sentence(name):
    """A step name for use mid-sentence: 'Name lookups (DNS)' -> 'name lookups (DNS)'; 'Wi-Fi ...' stays."""
    return name if name.startswith("Wi-Fi") else name[:1].lower() + name[1:]


def conclusion(steps):
    """(status, headline, detail) summarising the steps: the first problem is the most likely cause."""
    for item in steps:
        if item["status"] == FAIL:
            return FAIL, "Most likely cause: %s" % _in_sentence(item["name"]), item["meaning"] or item["found"]
    warnings = [item for item in steps if item["status"] == WARN]
    if warnings:
        return WARN, "Nothing is broken, but check: %s" % ", ".join(_in_sentence(w["name"]) for w in warnings), \
            warnings[0]["meaning"] or warnings[0]["found"]
    if not steps:
        return INFO, "Nothing to show", ""
    return PASS, "Every check passed", ("Everything Tracewire can test from here works. If the problem comes and "
                                        "goes, run this again while it is happening.")


def run(symptom, env=None, site="", say=lambda text: None, monitor=None):
    """Runs one symptom's checks. monitor: the latency monitor (for the slow / Wi-Fi / choppy checks).
    Returns {"symptom", "site", "steps", "conclusion", "started", "took"}."""
    env = env or Env()
    started = time.time()
    if symptom == "no_internet":
        steps = check_no_internet(env, say)
    elif symptom == "website":
        steps = check_website(env, site, say)
    elif symptom == "slow":
        steps = check_slow(env, monitor, say)
    elif symptom == "wifi_drops":
        steps = check_wifi_drops(env, monitor, say)
    elif symptom == "choppy":
        steps = check_choppy(env, monitor, say)
    else:
        steps = [step("Unknown check", FAIL, "There is no check called %s." % symptom)]
    return {"symptom": symptom, "site": site, "steps": steps, "conclusion": conclusion(steps),
            "started": started, "took": time.time() - started}


def report_text(result):
    """The result as plain text, for the clipboard."""
    title = dict((key, text) for key, text, _ in SYMPTOMS).get(result["symptom"], result["symptom"])
    lines = ["Tracewire troubleshooting - %s%s" % (title, (": " + result["site"]) if result["site"] else ""),
             time.strftime("Run %d %b %Y %H:%M:%S", time.localtime(result["started"])), ""]
    status, headline, detail = result["conclusion"]
    lines += [headline.upper(), detail, ""]
    for number, item in enumerate(result["steps"], 1):
        lines.append("%d. %s [%s]" % (number, item["name"], STATUS_TEXT[item["status"]]))
        lines.append("   Found: " + item["found"])
        if item["meaning"]:
            lines.append("   Means: " + item["meaning"])
        for fix in item["fixes"]:
            lines.append("   Try: " + fix)
    lines += ["", "Tracewire only tested and read; it changed nothing."]
    return "\n".join(lines)
