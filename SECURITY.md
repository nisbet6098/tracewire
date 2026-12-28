# Security policy

Tracewire can run as administrator and reads data from the network, so security reports are taken seriously.

## Reporting a flaw

**Please do not open a public issue for a security flaw.**

Report it privately through GitHub: open this repository's **Security** tab and choose **Report a vulnerability**.
Only the maintainers can see the report.

Please include:

- the Tracewire version (Settings, About) and your Windows version
- whether Tracewire was running as administrator
- the steps to reproduce it, and what an attacker could do with it

**Please leave out** your `settings.json`, which can hold your abuse.ch key in plain text, and the databases in
`%APPDATA%\Tracewire`, which describe your network. Check `crash.log` and screenshots for private details first.

## What to expect

Tracewire is maintained by one person in their spare time, so there is no guaranteed response time and no bug bounty.
Please allow a reasonable time for a fix before publishing details.

## Supported versions

Only the latest release gets security fixes.

## Especially useful reports

- a way for an ordinary program to gain administrator rights through Tracewire, or through the sign-in
  task or installer made by `build.ps1`
- running a command, or an option that should be refused, through the Tools consoles
- a feed, news item, DNS name or captured packet that makes Tracewire run code or misbehave
- the abuse.ch key or your network records being exposed or sent somewhere they should not be

## Known limitations (no need to report)

- The abuse.ch key is stored in plain text in `settings.json`, readable by programs running as you.
- When Tracewire runs from an ordinary folder as administrator, programs running as you could change its code first.
  The README explains this.

A wrong alert, or a listed address that was not flagged, is an ordinary bug: a public issue is fine.
