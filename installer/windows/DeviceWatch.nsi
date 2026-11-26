Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"

!define APPNAME "Device Watch"
!ifndef VERSION
!define VERSION "0.3.1"
!endif
!ifndef PAYLOAD
!define PAYLOAD "payload"
!endif
!ifndef OUTFILE
!define OUTFILE "..\..\dist\DeviceWatch-Setup-${VERSION}.exe"
!endif

Name "${APPNAME} ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\DeviceWatch"
InstallDirRegKey HKCU "Software\DeviceWatch" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
SetCompressorDictSize 32
BrandingText "Device Watch ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1033 "ProductName" "${APPNAME}"
VIAddVersionKey /LANG=1033 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1033 "FileDescription" "${APPNAME} installer"
VIAddVersionKey /LANG=1033 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1033 "LegalCopyright" "Device Watch"

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\Start Device Watch.cmd"
!define MUI_FINISHPAGE_RUN_TEXT "Start Device Watch dashboard"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_LANGUAGE "English"

Section "Device Watch server, dashboard and monitoring agent" SEC_CORE
    SectionIn RO
    SetOutPath "$INSTDIR"
    File /r "${PAYLOAD}\*.*"

    ; Create the persistent token and database without overwriting existing data.
    nsExec::ExecToLog '"$INSTDIR\runtime\python.exe" "$INSTDIR\bootstrap.py"'
    IfFileExists "$INSTDIR\token.txt" token_ready
    MessageBox MB_ICONEXCLAMATION "Device Watch files were installed, but initialisation failed. Start Device Watch once to create the token."
token_ready:

    CreateDirectory "$SMPROGRAMS\Device Watch"
    CreateShortCut "$SMPROGRAMS\Device Watch\Device Watch dashboard.lnk" "$INSTDIR\Start Device Watch.cmd"
    CreateShortCut "$SMPROGRAMS\Device Watch\Start monitoring agent.lnk" "$INSTDIR\Start Device Watch Agent.cmd"
    CreateShortCut "$SMPROGRAMS\Device Watch\Install agent autostart (admin).lnk" "$INSTDIR\Install Agent Autostart.cmd"
    CreateShortCut "$SMPROGRAMS\Device Watch\Read me.lnk" "$INSTDIR\README.md"
    CreateShortCut "$SMPROGRAMS\Device Watch\Uninstall Device Watch.lnk" "$INSTDIR\Uninstall.exe"
    IfFileExists "$INSTDIR\DeviceWatchAgent.apk" 0 no_apk
    CreateShortCut "$SMPROGRAMS\Device Watch\Android agent APK.lnk" "$INSTDIR\DeviceWatchAgent.apk"
no_apk:

    WriteUninstaller "$INSTDIR\Uninstall.exe"
    WriteRegStr HKCU "Software\DeviceWatch" "InstallDir" "$INSTDIR"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeviceWatch" "DisplayName" "${APPNAME}"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeviceWatch" "DisplayVersion" "${VERSION}"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeviceWatch" "Publisher" "Device Watch"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeviceWatch" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeviceWatch" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeviceWatch" "DisplayIcon" "$INSTDIR\Uninstall.exe"
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeviceWatch" "NoModify" 1
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeviceWatch" "NoRepair" 1
SectionEnd

Section "Desktop shortcut" SEC_DESKTOP
    CreateShortCut "$DESKTOP\Device Watch.lnk" "$INSTDIR\Start Device Watch.cmd"
SectionEnd

Section /o "Start monitoring when I sign in (non-elevated)" SEC_STARTUP
    CreateShortCut "$SMSTARTUP\Device Watch Agent.lnk" "$INSTDIR\Start Device Watch Agent.cmd"
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
    !insertmacro MUI_DESCRIPTION_TEXT ${SEC_CORE} "Server, dashboard, Windows monitoring agent and a private Python runtime. No administrator rights or separate Python install are required."
    !insertmacro MUI_DESCRIPTION_TEXT ${SEC_DESKTOP} "Place a Device Watch shortcut on the desktop."
    !insertmacro MUI_DESCRIPTION_TEXT ${SEC_STARTUP} "Start the agent at sign-in without elevation. Sign-in log monitoring still requires running it as administrator, either from the shortcut or via Install Agent Autostart."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
    Delete "$SMPROGRAMS\Device Watch\Device Watch dashboard.lnk"
    Delete "$SMPROGRAMS\Device Watch\Start monitoring agent.lnk"
    Delete "$SMPROGRAMS\Device Watch\Install agent autostart (admin).lnk"
    Delete "$SMPROGRAMS\Device Watch\Read me.lnk"
    Delete "$SMPROGRAMS\Device Watch\Android agent APK.lnk"
    Delete "$SMPROGRAMS\Device Watch\Uninstall Device Watch.lnk"
    RMDir "$SMPROGRAMS\Device Watch"
    Delete "$DESKTOP\Device Watch.lnk"
    Delete "$SMSTARTUP\Device Watch Agent.lnk"

    Delete "$INSTDIR\server.py"
    Delete "$INSTDIR\launch.py"
    Delete "$INSTDIR\detection.py"
    Delete "$INSTDIR\bootstrap.py"
    Delete "$INSTDIR\README.md"
    Delete "$INSTDIR\DeviceWatchAgent.apk"
    Delete "$INSTDIR\Start Device Watch.cmd"
    Delete "$INSTDIR\Start Device Watch Agent.cmd"
    Delete "$INSTDIR\Install Agent Autostart.cmd"
    Delete "$INSTDIR\Remove Agent Autostart.cmd"
    Delete "$INSTDIR\install_autostart.ps1"
    RMDir /r "$INSTDIR\agent"
    RMDir /r "$INSTDIR\static"
    RMDir /r "$INSTDIR\runtime"
    Delete "$INSTDIR\Uninstall.exe"

    MessageBox MB_YESNO|MB_DEFBUTTON2 "Also delete your token, incident database and evidence files? This cannot be undone." IDNO keep_data
    Delete "$INSTDIR\token.txt"
    Delete "$INSTDIR\watch.sqlite3"
    Delete "$INSTDIR\watch.sqlite3-wal"
    Delete "$INSTDIR\watch.sqlite3-shm"
    Delete "$INSTDIR\agent-queue.jsonl"
    RMDir /r "$INSTDIR\evidence"
keep_data:
    RMDir "$INSTDIR"

    DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeviceWatch"
    DeleteRegKey HKCU "Software\DeviceWatch"
SectionEnd
