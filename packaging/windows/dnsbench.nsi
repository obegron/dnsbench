; Needs /DVERSION=x.y.z, a "dist" directory with the files to install, and
; "uninstall-files.nsh" made from it by make_uninstall_list.sh.
Unicode true
!include "MUI2.nsh"

!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\DNSBench"

Name "DNSBench"
OutFile "dnsbench-setup.exe"
InstallDir "$LOCALAPPDATA\DNSBench"
InstallDirRegKey HKCU "${UNINSTALL_KEY}" "InstallLocation"
RequestExecutionLevel user
SetCompressor /SOLID lzma

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "DNSBench"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "DNSBench installer"
VIAddVersionKey "LegalCopyright" "MIT License"

!define MUI_ICON "dnsbench.ico"
!define MUI_UNICON "dnsbench.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\dnsbench.exe"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "DNSBench"
    SectionIn RO
    SetOutPath "$INSTDIR"
    File /r "dist/*.*"
    WriteUninstaller "$INSTDIR\Uninstall.exe"

    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "DNSBench"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" "$\"$INSTDIR\Uninstall.exe$\""
    WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" "$\"$INSTDIR\Uninstall.exe$\" /S"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\dnsbench.exe"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "DNSBench"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "URLInfoAbout" "https://github.com/obegron/dnsbench"
    WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
    WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1

    CreateShortcut "$SMPROGRAMS\DNSBench.lnk" "$INSTDIR\dnsbench.exe"
SectionEnd

Section "Desktop shortcut" DesktopShortcut
    CreateShortcut "$DESKTOP\DNSBench.lnk" "$INSTDIR\dnsbench.exe"
SectionEnd

Section "Uninstall"
    Delete "$SMPROGRAMS\DNSBench.lnk"
    Delete "$DESKTOP\DNSBench.lnk"
    ; Remove only what was installed. The user may have picked a folder that
    ; holds other files, so never delete it recursively.
    !include "uninstall-files.nsh"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"
    DeleteRegKey HKCU "${UNINSTALL_KEY}"
SectionEnd
