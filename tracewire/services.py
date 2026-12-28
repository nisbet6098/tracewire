"""Friendly names for well-known network ports."""

COMMON_PORTS = {
    20: "FTP data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "Email (SMTP)",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "Email (POP3)",
    123: "Time sync (NTP)",
    135: "Windows RPC",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    143: "Email (IMAP)",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "File sharing (SMB)",
    465: "Email (SMTPS)",
    587: "Email (SMTP)",
    993: "Email (IMAPS)",
    995: "Email (POP3S)",
    1900: "Device discovery (SSDP)",
    3306: "MySQL",
    3389: "Remote Desktop",
    5353: "Device discovery (mDNS)",
    5355: "Name lookup (LLMNR)",
    5432: "PostgreSQL",
    5900: "VNC",
    8080: "HTTP (alternate)",
    8443: "HTTPS (alternate)",
}


def service_name(protocol, port):
    """Return a plain-language name for a port, or an empty string if it is not well known."""
    if protocol == "UDP" and port == 443:
        return "QUIC (web)"
    return COMMON_PORTS.get(port, "")