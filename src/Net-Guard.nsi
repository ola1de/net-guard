; Net Guard v1.0 - stops Windows Update checking, background data eating
; and background internet on the Dell Chromebook 3100. Only the app in
; front of you (plus pinned apps) may use the internet.
; Built by Omotoso Omotayo Olawande — github.com/ola1de
Unicode True
SetCompressor /SOLID lzma
RequestExecutionLevel admin

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"

Name "Net Guard"
BrandingText "Built by Omotoso Omotayo Olawande — github.com/ola1de"
OutFile "../your_files/Net-Guard-v1.0-26Dec2026.exe"
InstallDir "$PROGRAMFILES64\Net Guard"
VIProductVersion "1.0.0.0"
VIAddVersionKey "ProductName" "Net Guard"
VIAddVersionKey "CompanyName" "Omotoso Omotayo Olawande"
VIAddVersionKey "FileDescription" "Net Guard - no background internet; only the foreground app may connect"
VIAddVersionKey "FileVersion" "1.0.0.0"
VIAddVersionKey "LegalCopyright" "Built by Omotoso Omotayo Olawande — github.com/ola1de"

Var PowerShell
Var SetupExit
Var PreflightExit
Var Trimmed

!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "No background internet. Only the app in front of you."
!define MUI_WELCOMEPAGE_TEXT "Net Guard does three things permanently, until you turn it off from its tray icon:$\r$\n$\r$\n1. Windows Update stops checking and downloading: update services and tasks are disabled, Delivery Optimization and driver searching are off, and Store/Google/Edge/Adobe/Office updaters are disabled too.$\r$\n2. Background data eating stops: telemetry, advertising ID, activity history, web search, Widgets/news, Copilot, error-report uploads and background Store apps are turned off, and every network is set to metered.$\r$\n3. Background internet stops: the firewall blocks outbound traffic by default, and Net Guard allows only the app currently in front of you (with 30 seconds grace when you switch). Pin an app from the tray to always allow it - right for calls, downloads and sync. Allow-all for 1 hour is one click.$\r$\n$\r$\nHonest trade-offs: push notifications, background mail/cloud sync and minimized calls stop unless the app is pinned, and Defender/Windows security updates stay off while protection is on. Everything Net Guard changes is recorded first: Restore Everything in the tray, or uninstalling, puts it all back exactly. An enforcement check every 15 minutes stops Windows quietly turning it back on.$\r$\n$\r$\nBuilt by Omotoso Omotayo Olawande — github.com/ola1de$\r$\nFor Coffee (BTC): bc1qylg5s8eta989ltn6ggyvrqfk0ptjztv3h5q3ty"
!define MUI_FINISHPAGE_TITLE "Net Guard is on"
!define MUI_FINISHPAGE_TEXT "Look for the green N icon near the clock. Background internet is now off: only the app in front of you can connect, plus anything you pin.$\r$\n$\r$\nRight-click the green N icon to: pin the current app (always allow - use this for WhatsApp/Telegram calls, big downloads, OneDrive sync), allow all internet for 1 hour, view the report of everything switched off, or Restore Everything to undo it all.$\r$\n$\r$\nTest it: open your browser - pages load. Switch to another app for over 30 seconds - the browser's background traffic is cut. Windows Update will no longer check or download, and every network is metered.$\r$\n$\r$\nUninstall any time from Settings > Apps - it restores every original setting first, then removes itself completely.$\r$\n$\r$\nBuilt by Omotoso Omotayo Olawande — github.com/ola1de$\r$\nFor Coffee (BTC): bc1qylg5s8eta989ltn6ggyvrqfk0ptjztv3h5q3ty"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_LANGUAGE "English"

Function TrimCRLF
  trim_loop:
    StrCpy $R9 $Trimmed 1 -1
    ${If} $R9 == "$\r"
    ${OrIf} $R9 == "$\n"
      StrCpy $Trimmed $Trimmed -1
      Goto trim_loop
    ${EndIf}
FunctionEnd

Function .onInit
  SetShellVarContext all
  SetRegView 64
  StrCpy $PowerShell "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" 0 +2
    StrCpy $PowerShell "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "Net-Guard.ps1"
  ExecWait '"$PowerShell" -NoProfile -ExecutionPolicy Bypass -File "$PLUGINSDIR\Net-Guard.ps1" -Mode Preflight -ResultFile "$PLUGINSDIR\preflight.txt"' $PreflightExit
  IfFileExists "$PLUGINSDIR\preflight.txt" +3
    MessageBox MB_OK|MB_ICONSTOP "Net Guard could not check this PC, so nothing was installed or changed. Please run the installer again, and if it repeats, send Muse a photo of this message."
    Abort
  FileOpen $0 "$PLUGINSDIR\preflight.txt" r
  FileRead $0 $1
  FileRead $0 $2
  FileClose $0
  StrCpy $Trimmed $1
  Call TrimCRLF
  StrCpy $1 $Trimmed
  StrCpy $Trimmed $2
  Call TrimCRLF
  StrCpy $2 $Trimmed "" 8
  ${If} $1 != "Code=0"
    MessageBox MB_OK|MB_ICONSTOP "$2"
    Abort
  ${EndIf}
FunctionEnd

Section "Net Guard" SecMain
  SetShellVarContext all
  SetRegView 64
  SetOutPath "$INSTDIR"
  File "Net-Guard.ps1"
  File "README.txt"
  File "CREDITS.txt"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetGuard" "DisplayName" "Net Guard"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetGuard" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetGuard" "Publisher" "Omotoso Omotayo Olawande"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetGuard" "DisplayVersion" "1.0"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetGuard" "InstallLocation" "$INSTDIR"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetGuard" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetGuard" "NoRepair" 1
  CreateDirectory "$SMPROGRAMS\Net Guard"
  CreateShortCut "$SMPROGRAMS\Net Guard\Net Guard.lnk" "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$INSTDIR\Net-Guard.ps1" -Mode Tray'
  CreateShortCut "$SMPROGRAMS\Net Guard\Latest Report.lnk" "$WINDIR\System32\notepad.exe" '"$APPDATA\Net Guard\Latest-Report.txt"'
  CreateShortCut "$SMPROGRAMS\Net Guard\View Log.lnk" "$WINDIR\System32\notepad.exe" '"$APPDATA\Net Guard\Net-Guard-Log.txt"'
  CreateShortCut "$SMPROGRAMS\Net Guard\Restore Everything.lnk" "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$INSTDIR\Net-Guard.ps1" -Mode Restore'
  CreateShortCut "$SMPROGRAMS\Net Guard\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
  DetailPrint "Applying Net Guard: recording original settings, stopping updates and background data, foreground-only firewall..."
  ExecWait '"$PowerShell" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\Net-Guard.ps1" -Mode Setup -InstallDir "$INSTDIR" -ResultFile "$PLUGINSDIR\setup.txt"' $SetupExit
  IfFileExists "$PLUGINSDIR\setup.txt" 0 setup_done
    FileOpen $0 "$PLUGINSDIR\setup.txt" r
  setup_read:
    FileRead $0 $1
    IfErrors setup_close
    StrCpy $Trimmed $1
    Call TrimCRLF
    DetailPrint "Setup: $Trimmed"
    Goto setup_read
  setup_close:
    FileClose $0
  setup_done:
  DetailPrint "Setup finished with code $SetupExit. Report: C:\ProgramData\Net Guard\Latest-Report.txt"
  ${If} $SetupExit != 0
    MessageBox MB_OK|MB_ICONEXCLAMATION "Net Guard files are installed, but setup reported a problem (see the details above and the log in C:\ProgramData\Net Guard). Background internet may not be fully blocked until this is fixed - please send Muse the log. Restore Everything in the Start Menu undoes all changes."
  ${EndIf}
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  SetRegView 64
  StrCpy $PowerShell "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" 0 +2
    StrCpy $PowerShell "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  ; Cleanup restores every original setting before removing Net Guard.
  IfFileExists "$INSTDIR\Net-Guard.ps1" 0 +2
    ExecWait '"$PowerShell" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\Net-Guard.ps1" -Mode Cleanup -InstallDir "$INSTDIR"' $SetupExit
  ExecWait '"$WINDIR\System32\schtasks.exe" /Delete /TN "Net Guard" /F'
  ExecWait '"$WINDIR\System32\schtasks.exe" /Delete /TN "Net Guard Enforce" /F'
  RMDir /r "$SMPROGRAMS\Net Guard"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetGuard"
  RMDir /r "$INSTDIR"
  DetailPrint "Net Guard removed and original settings restored: tasks, firewall rules, services, policies, metered costs, shortcuts and program folder."
SectionEnd
