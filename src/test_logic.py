#!/usr/bin/env python3
"""Net Guard checks: pass-decision simulation + static safety audit.

The decision function mirrors Get-PassDecision in Net-Guard.ps1.
The audit fails if backup-before-apply, restore, or the networking
basics (DNS/DHCP) ever go missing.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

PS1 = (Path(__file__).parent / "Net-Guard.ps1").read_text(encoding="utf-8")
NSI = (Path(__file__).parent / "Net-Guard.nsi").read_text(encoding="utf-8")

failures = []


def check(name, condition):
    print(("PASS " if condition else "FAIL ") + name)
    if not condition:
        failures.append(name)


def decide(fg, current, grace, grace_until, now, protection=True, allow_all=False):
    if not protection or allow_all:
        return ("", "", "none")
    if fg and fg != current:
        return (fg, current if current and current != fg else "", "switch")
    if not fg and current:
        return ("", current, "to-grace")
    if grace and now >= grace_until:
        return (current, "", "grace-expired")
    return (current, grace, "none")


now = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
future = now + timedelta(seconds=30)
cases = [
    ("browser opens -> pass browser", decide("chrome", "", "", future, now), ("chrome", "", "switch")),
    ("switch chrome->whatsapp -> grace chrome", decide("whatsapp", "chrome", "", future, now), ("whatsapp", "chrome", "switch")),
    ("same app stays -> none", decide("chrome", "chrome", "", future, now), ("chrome", "", "none")),
    ("desktop in front -> current to grace", decide("", "chrome", "", future, now), ("", "chrome", "to-grace")),
    ("grace expired -> grace cleared", decide("whatsapp", "whatsapp", "chrome", now, now), ("whatsapp", "", "grace-expired")),
    ("grace still running -> none", decide("whatsapp", "whatsapp", "chrome", future, now), ("whatsapp", "chrome", "none")),
    ("allow-all -> no pass management", decide("chrome", "", "", future, now, allow_all=True), ("", "", "none")),
    ("protection off -> no pass management", decide("chrome", "", "", future, now, protection=False), ("", "", "none")),
    ("return to grace app -> switch back", decide("chrome", "whatsapp", "chrome", future, now), ("chrome", "whatsapp", "switch")),
]
for name, got, want in cases:
    check(name, got == want)

# --- Static safety audit ---
check("backup created before first apply",
      "New-EmptyBackup" in PS1 and PS1.index("Disable-Services -Backup $backup") > PS1.index("New-EmptyBackup"))
check("original firewall profiles recorded",
      "firewallProfiles" in PS1 and "DefaultOutboundAction" in PS1)
check("disabled allow rules recorded for restore",
      "disabledRules" in PS1 and "Enable-NetFirewallRule" in PS1)
check("DNS/DHCP basics kept",
      "Core Networking - DNS" in PS1 and "-Service 'Dnscache'" in PS1 and "-Service 'Dhcp'" in PS1)
check("outbound default Block applied",
      "DefaultOutboundAction $outbound" in PS1 and "'Block'" in PS1)
check("update services disabled incl. medic",
      all(s in PS1 for s in ["'wuauserv'", "'UsoSvc'", "'WaaSMedicSvc'", "'BITS'", "'DoSvc'"]))
check("NoAutoUpdate policy set", "'NoAutoUpdate', 1" in PS1)
check("background apps force-denied", "'LetAppsRunInBackground', 2" in PS1)
check("metered UserCost=2 + wifi fixed",
      "UserCost -Value 2" in PS1 and "cost=fixed" in PS1)
check("system shell never gets foreground pass",
      "'explorer'" in PS1 and "'svchost'" in PS1 and "SystemProcessNames" in PS1)
check("stale pass killed when tray gone",
      "Tray not running" in PS1)
check("enforcement re-applies on drift",
      "Invoke-Enforce" in PS1 and "drift" in PS1)
check("restore removes Net Guard rules",
      "Remove-NetFirewallRule" in PS1 and "Restore-Protection" in PS1)
check("uninstall restores before removing",
      PS1.index("Restore-Protection -Reason 'Uninstall'") < PS1.index("Remove-Item -LiteralPath $script:DataDir"))
check("no brute-force DLL renaming", "takeown" not in PS1.lower() and "wuaueng" not in PS1)
check("credit, coffee, ETH tip present",
      "github.com/ola1de" in PS1
      and "bc1qylg5s8eta989ltn6ggyvrqfk0ptjztv3h5q3ty" in PS1
      and "0x158Fe4B4e1d0F456586fcFE4D2F1a7e64aF50185" in PS1)
check("single uninstall entry", "CurrentVersion\\Uninstall\\NetGuard" in NSI)
check("brace balance", PS1.count("{") == PS1.count("}"))
check("paren balance", PS1.count("(") == PS1.count(")"))

print()
if failures:
    print(f"{len(failures)} FAILURE(S): {failures}")
    sys.exit(1)
print("All Net Guard checks passed.")
