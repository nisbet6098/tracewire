# Tracewire

Tracewire is a Windows desktop app that shows what your computer is doing on the network, in plain English. It is a
small security console and a network troubleshooting tool in one window.

**It alerts; it does not act.** Tracewire never blocks a connection, quarantines a file or applies a fix. It shows
you what it saw, what that might mean and what you could try. You decide.

## Features

**Monitor**
- **Overview:** live download and upload speeds, a two-minute graph and session totals.
- **Traffic:** how much data each program, host and service uses, from live packet capture (needs Npcap and
  administrator rights).
- **Connections:** every network connection on this computer, live and searchable.
- **Usage:** data used per hour and per day while Tracewire is running.
- **History:** past connections, alerts and device events, kept for 7, 30, 90 or 365 days (30 by default).

**Network**
- **Network Map:** your router, the devices on your network and the routers on the way out, with alerts for new
  devices.
- **Hosts, Locations, Interfaces, Protocols:** who you are talking to, which country and organisation they are in,
  your adapters, and traffic by service and port.

**Performance**
- **Latency:** regular pings to your router, the hops beyond it and the internet, showing where a slowdown starts.
- **Speed Test:** download, upload and latency against Cloudflare, with saved results.
- **Troubleshoot:** step-by-step checks for no internet, a website that won't load, slow internet, Wi-Fi drops and
  choppy calls or games.

**Security**
- **Alerts:** unencrypted services, ports open to the network, unusual ports, bursts of connections and new
  listeners. You can trust programs, ignore alerts and set the minimum level.
- **Threat Center:** a triage queue for detections, cases with evidence and HTML reports, an indicator lookup, threat
  feeds, known-exploited vulnerabilities matched to your installed programs, and security news.

**Tools**
- Consoles for ping, tracert, pathping, nslookup, ipconfig, netstat, arp, route, port checks, HTTP headers,
  redirects, TLS certificates and Wi-Fi details. Options known to change settings, write files or send data are
  refused.

It also has a tray icon, pop-up notifications, CSV and JSON export, and six themes.

## Requirements

- 64-bit Windows 10 or 11.
- [Python](https://www.python.org/downloads/) 3.14, 64-bit. Tracewire 1.0.0 was developed with 3.14 on Windows 11;
  other versions have not been tested.
- [Npcap](https://npcap.com/#download), for the Traffic page only. Everything else works without it. Npcap is a
  separate product with its own licence, so it is not included here. Its free edition has limits on use and may not be
  redistributed.
- Administrator rights, for live capture on the Traffic page only.

## Install and run

Tracewire is released as source code. There is no ready-made installer yet: a packaged copy would also contain other
projects' software, and one licence question about that (OpenSSL's) is still to be settled. You can
[build your own](#build-your-own-copy).

1. Get the code: choose **Code**, then **Download ZIP** on this project's GitHub page and extract it, or download the
   source from a release.
2. Open PowerShell in the folder that contains `run.py`, then create a private Python environment and install what
   Tracewire needs. This downloads about 260 MB, mostly the Qt toolkit, and uses about 700 MB of disk space:

   ```powershell
   py -3.14 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

3. Start Tracewire:

   ```powershell
   .\.venv\Scripts\python.exe run.py
   ```

4. For the Traffic page, install Npcap, then use that page's **Restart as administrator** button.

Closing the window leaves Tracewire running in the tray. To quit, right-click the tray icon. Only one copy runs at a
time, so quit any other copy first.

**Before you run it as administrator:** any program running as you can change files in an ordinary folder, including
this one, and Tracewire would then run those changes with full rights. Keep the code in a folder only administrators
can change if that matters to you.

Starting with Windows does not work when running from source. It needs a copy you have built and installed.

To test packet capture, run this from an administrator PowerShell:

```powershell
.\.venv\Scripts\python.exe -m tracewire.capture_check
```

To remove Tracewire, quit it and delete the folder. Your records stay in `%APPDATA%\Tracewire` until you delete that
folder too.

## What it stores and what it contacts

Tracewire's records stay on your computer, in `%APPDATA%\Tracewire`. Capture reads packet headers (addresses, ports
and sizes), not contents, and its totals are kept in memory only. History records which program connected where and
when, never what was sent.

If you add an abuse.ch key, it is stored **in plain text** in `settings.json` in that folder. Do not share that file.

Tracewire makes these requests:

| What | When |
| --- | --- |
| Pings to 1.1.1.1, 8.8.8.8, your router, nearby hops and any targets you add | All the time |
| A scan of your own network and a short trace towards 1.1.1.1 | Every 5 minutes by default; can be turned off |
| Reverse DNS for hosts you connect to | While the Hosts page (can be turned off there) or the Export tab is open, or when you press Reverse DNS in Intel lookup |
| Threat feeds: abuse.ch and Spamhaus | On a schedule; can be turned off |
| Vulnerability data: CISA (or its GitHub copy), EPSS and NVD | On a schedule; can be turned off. NVD also when you select a flaw |
| News feeds: NCSC, CISA, Microsoft, Chrome Releases, BleepingComputer, The Record, The Hacker News, Krebs on Security | On a schedule; can be turned off |
| ipwho.is, which receives the public addresses you connect to | Only if you turn Locations on |
| Cloudflare speed test | When you run one |
| Google, Cloudflare, Microsoft's connection test, and any site you type | When you run Troubleshoot |
| Whatever address you give a tool | When you run it |

## Known limits

- It sees **this computer's** traffic only, not the rest of your network.
- An alert is a reason to look, not proof. The rules use addresses and ports and cannot see inside traffic.
- Device types and makers on the Network Map are guesses.
- Scans can miss sleeping phones, and a device that changes its MAC address can look new again.
- Website names come from Windows' DNS cache. Programs that use their own encrypted DNS do not appear there.
- "Seen for" times in History are estimates.
- Usage is recorded only while Tracewire is running.
- A vulnerability match is based on program names and, where available, versions. Check before acting on it.
- If your antivirus inspects secure web traffic, the TLS certificate tool shows the antivirus's certificate, not the
  site's own.
- Feeds can be empty or unavailable. No match does not mean an address is safe.
- Changing the theme restarts the app.

## Build your own copy

You can package Tracewire as a normal Windows app with an installer for your own use. Create the environment as in
step 2 above, install [Inno Setup 6](https://jrsoftware.org/isinfo.php) (6.3 or later), then run this from an ordinary
PowerShell window (not Git Bash, which can add unwanted files to the build):

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

This installs PyInstaller into `.venv` and writes `dist\installer\Tracewire-Setup-<version>.exe`. The installer puts
Tracewire in Program Files, offers to start it with Windows as administrator, and asks about your records when you
uninstall. The version number comes from `tracewire\__init__.py`.

If you give your build to anyone else, you are responsible for meeting the licences of everything inside it.

## Data sources and their terms

The licence below covers Tracewire's code, not the data it downloads. You are responsible for following each source's
terms. Checked on 28 December 2026, except where noted.

- **[abuse.ch](https://abuse.ch/terms-of-use/):** URLhaus and ThreatFox are free for not-for-profit use under fair
  use, and commercial use may need a paid subscription. Both need your own free key from
  [auth.abuse.ch](https://auth.abuse.ch/). Feodo Tracker data is CC0, free for any use. Its lists were empty when
  checked.
- **[Spamhaus DROP](https://www.spamhaus.org/drop/terms/):** free of charge under Spamhaus's terms. The data is
  protected by copyright, and the Spamhaus name may not be used in marketing. Data © The Spamhaus Project.
- **NVD:** This product uses the NVD API but is not endorsed or certified by the NVD. (Its terms page could not be
  read on the date above.)
- **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)** and
  **[EPSS](https://www.first.org/epss/)** by FIRST: free, public vulnerability data.
- **[ipwho.is](https://ipwhois.io/):** the free plan allows 1,000 lookups a day. Tracewire stops at 900.
- **News:** headlines and short summaries from each publisher's own feed, linked to the publisher's site.

Tracewire is not affiliated with or endorsed by any of these organisations.

## Security

See [SECURITY.md](SECURITY.md) for how to report a flaw. Please do not post security flaws as public issues.

## Licence

Copyright © 2026 NTcyber. Tracewire is released under the GNU General Public License, version 2 only
(`GPL-2.0-only`). See [LICENSE](LICENSE). It comes with no warranty.
