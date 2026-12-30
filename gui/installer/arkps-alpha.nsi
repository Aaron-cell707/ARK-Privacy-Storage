; ARK-PS Alpha 0.3.0-alpha.1 — per-user Windows test installer.
; Built with NSIS 3.13 (makensis). This is a development test installer:
; unsigned, no auto-update, no service, no machine-wide changes.

Unicode true
ManifestDPIAware true
RequestExecutionLevel user

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"

!define APP_NAME "ARK-PS Alpha"
!define APP_VERSION "0.3.0-alpha.1"
!define APP_PUBLISHER "ARK-PS Project (development build)"
!define APP_EXE "arkps-desktop.exe"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ARKPSAlpha"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "..\..\artifacts\P3\arkps-alpha-${APP_VERSION}-setup.exe"
InstallDir "$LOCALAPPDATA\Programs\ARK-PS Alpha"
InstallDirRegKey HKCU "${UNINST_KEY}" "InstallLocation"
BrandingText "ARK-PS Alpha — development build, not production certified"

VIProductVersion "0.3.0.1"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "ARK-PS encrypted archive manager (Alpha test installer)"
VIAddVersionKey "LegalCopyright" "Development build — not production certified"

!define MUI_ABORTWARNING
!define MUI_ICON "..\src-tauri\icons\icon.ico"
!define MUI_UNICON "..\src-tauri\icons\icon.ico"
!define MUI_WELCOMEPAGE_TITLE "安装 ARK-PS Alpha ${APP_VERSION}"
!define MUI_WELCOMEPAGE_TEXT "这是 ARK-PS 的 Windows 图形界面测试版。$\r$\n$\r$\n它是本地加密归档工具，不会连接云服务。测试版未签名、未做第三方密码学审计，请勿用于唯一的重要数据副本。$\r$\n$\r$\n需要 Microsoft Edge WebView2 Runtime（多数 Windows 10/11 已自带）。"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "启动 ARK-PS Alpha"
!define MUI_FINISHPAGE_TEXT "安装完成。$\r$\n$\r$\n提醒：本构建是 Alpha 测试版，未签名，也没有第三方安全审计。文件关联可在程序的“设置”中关闭。"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

Section "ARK-PS Alpha（必需）" SEC_APP
  SectionIn RO
  SetOutPath "$INSTDIR"
  SetOverwrite on

  File "..\..\tmp\p3\gui-target\release\arkps-desktop.exe"
  File "E:\Toolchains\cargo-target\arkps\release\arkps.exe"
  File "E:\Toolchains\cargo-target\arkps\release\arkps-recovery.exe"
  File "..\packaging\README.txt"
  File "..\packaging\SECURITY-AND-LIMITATIONS.txt"
  File "..\packaging\THIRD-PARTY-NOTICES.txt"
  File "..\src-tauri\icons\icon.ico"

  CreateDirectory "$SMPROGRAMS\ARK-PS Alpha"
  CreateShortcut "$SMPROGRAMS\ARK-PS Alpha\ARK-PS Alpha.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\icon.ico" 0
  CreateShortcut "$SMPROGRAMS\ARK-PS Alpha\卸载 ARK-PS Alpha.lnk" "$INSTDIR\uninstall.exe"
  CreateShortcut "$DESKTOP\ARK-PS Alpha.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\icon.ico" 0

  WriteUninstaller "$INSTDIR\uninstall.exe"

  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
  WriteRegStr HKCU "${UNINST_KEY}" "Comments" "Alpha development build — no auto-update, no telemetry"

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "${UNINST_KEY}" "EstimatedSize" "$0"
SectionEnd

Section /o "关联 .arkps 文件（当前用户）" SEC_ASSOC
  WriteRegStr HKCU "Software\Classes\.arkps" "" "ARKPS.Archive"
  WriteRegStr HKCU "Software\Classes\ARKPS.Archive" "" "ARK-PS 加密归档"
  WriteRegStr HKCU "Software\Classes\ARKPS.Archive\DefaultIcon" "" "$INSTDIR\icon.ico"
  WriteRegStr HKCU "Software\Classes\ARKPS.Archive\shell\open\command" "" '"$INSTDIR\${APP_EXE}" "%1"'
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_APP} "图形界面、命令行工具、独立恢复工具、说明文件。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_ASSOC} "把 .arkps 关联到本程序，仅写入 HKCU（当前用户），可在程序设置中关闭。"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Function .onInit
  ; Warn, but do not block: the runtime may be installed per-user or appear later.
  IfFileExists "$PROGRAMFILES32\Microsoft\EdgeWebView\Application\*.*" wv2_ok
  IfFileExists "$LOCALAPPDATA\Microsoft\EdgeWebView\Application\*.*" wv2_ok
  MessageBox MB_ICONINFORMATION|MB_OK "未检测到 Microsoft Edge WebView2 Runtime。$\r$\n$\r$\n程序启动需要它。请先从微软官网安装 Evergreen Runtime；本安装包不包含完整离线运行时。"
wv2_ok:
FunctionEnd

Section "Uninstall"
  ; Remove only association values this installer owns.
  ReadRegStr $0 HKCU "Software\Classes\.arkps" ""
  ${If} $0 == "ARKPS.Archive"
    DeleteRegValue HKCU "Software\Classes\.arkps" ""
  ${EndIf}
  DeleteRegKey HKCU "Software\Classes\ARKPS.Archive"

  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\arkps.exe"
  Delete "$INSTDIR\arkps-recovery.exe"
  Delete "$INSTDIR\README.txt"
  Delete "$INSTDIR\SECURITY-AND-LIMITATIONS.txt"
  Delete "$INSTDIR\THIRD-PARTY-NOTICES.txt"
  Delete "$INSTDIR\icon.ico"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\ARK-PS Alpha\ARK-PS Alpha.lnk"
  Delete "$SMPROGRAMS\ARK-PS Alpha\卸载 ARK-PS Alpha.lnk"
  RMDir "$SMPROGRAMS\ARK-PS Alpha"
  Delete "$DESKTOP\ARK-PS Alpha.lnk"

  DeleteRegKey HKCU "${UNINST_KEY}"
SectionEnd
