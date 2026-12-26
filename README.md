# Net Guard

![Net Guard](docs/cover.png)

**No background internet. Only the app in front of you may connect.**

Net Guard permanently stops Windows Update checking, background data
eating and background internet on a Windows PC — until you turn it off
from its tray icon. Built for a Dell Chromebook 3100 running Windows 11
on 16 GB where every megabyte of data and disk counts; useful anywhere
background traffic is not welcome.

## ⬇️ Download

**[Net-Guard-v1.0.exe](https://github.com/ola1de/net-guard/raw/main/release/Net-Guard-v1.0.exe)** (161 KB, single exe, no zip)

SHA-256: `c17680ad19c390204b0188d7efc0a5a04192793492c4dff948870fcc43378434`

Verify in PowerShell: `Get-FileHash .\Net-Guard-v1.0.exe`

## How to use

1. Run the exe, click **Yes** if Windows asks, read the welcome page
   (it lists the trade-offs), then **Install → Finish**. (Unsigned, so
   SmartScreen may ask: **More info → Run anyway**.)
2. A green **N** icon appears near the clock. Background internet is
   now off: open your browser and pages load; switch away for over
   30 seconds and its background traffic is cut.
3. Right-click the icon to **pin the current app** (always allow —
   right for calls, big downloads, sync), **allow all internet for
   1 hour**, view the report, or **Restore Everything**.

## The three layers

1. **Windows Update stopped** — update services (`wuauserv`, `UsoSvc`,
   `WaaSMedicSvc`, `BITS`, Delivery Optimization) and update tasks
   disabled, `NoAutoUpdate` policy set, driver searching off.
   Store/Google/Edge/Adobe/Mozilla/Office updaters disabled too.
2. **Background data stopped** — telemetry, advertising ID, activity
   history, web search, Widgets/news, Copilot, error-report uploads
   and background Store apps off; every Wi-Fi/Ethernet network set to
   **metered**; OneDrive no longer auto-starts.
3. **Foreground-only internet** — the firewall blocks outbound traffic
   by default and pre-existing outbound allow rules are disabled,
   except DNS/DHCP/IPv6 basics scoped to their own services. Net Guard
   watches the foreground window every second and allows only that
   app's program while it is in front of you, with a 30-second grace
   when you switch. Edge WebView2 companion traffic passes only while
   a real foreground app is allowed. An enforcement check at boot,
   after logon and **every 15 minutes** re-applies everything if
   Windows or an installer tries to turn background traffic back on.

## Honest trade-offs

- Push notifications, background mail/cloud sync and minimized calls
  stop unless the app is **pinned**.
- Defender signature updates and Windows security updates stay off
  while protection is on. Use **Restore Everything**, update, then
  turn protection back on for a patch session.
- Network printers, VPN clients and download helpers may need pinning
  (pin the VPN app itself).
- Some protected Windows tasks/services may refuse to disable; the
  report names them, and the firewall still blocks their traffic.

## Restore / uninstall

Everything Net Guard changes is recorded first in
`C:\ProgramData\Net Guard\backup.json`. **Restore Everything** (tray
or Start Menu) replays it exactly: services, tasks, policies, metered
costs and firewall profiles/rules return to their original state and
Net Guard's own rules are removed. Uninstalling from Settings → Apps
does the same restore first, then removes itself completely.

## Status

v1.0, first release (26 December 2026). Installer compiles clean and
the foreground-pass logic + safety audit in `src/test_logic.py` pass;
awaiting confirmation on the target Dell Chromebook 3100. If something
you need stops connecting, open an issue with the report/log attached.

## Source

Single PowerShell script (`src/Net-Guard.ps1`) installed by a single
NSIS installer (`src/Net-Guard.nsi`). Windows built-in tools only:
PowerShell, Task Scheduler, netsh and Windows Defender Firewall. No
third-party code, no account, no telemetry, nothing uploaded. Build
with `makensis Net-Guard.nsi`.

## Licence

MIT — see [LICENSE](LICENSE).

Built by Omotoso Omotayo Olawande — [github.com/ola1de](https://github.com/ola1de)
For Coffee (BTC): `bc1qylg5s8eta989ltn6ggyvrqfk0ptjztv3h5q3ty`
Tip (ETH/BNB): `0x158Fe4B4e1d0F456586fcFE4D2F1a7e64aF50185`

More free tools: [olawande.name.ng/p/free-tools.html](https://www.olawande.name.ng/p/free-tools.html)
