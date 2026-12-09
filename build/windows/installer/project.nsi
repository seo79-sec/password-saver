Unicode true
!define REQUEST_EXECUTION_LEVEL "user"
!define PRODUCT_EXECUTABLE "password-saver.exe"
!define UNINST_KEY_NAME "PasswordSaver"
!include "wails_tools.nsh"
!include "MUI2.nsh"

Name "${INFO_PRODUCTNAME}"
!ifndef SETUP_OUTFILE
    !define SETUP_OUTFILE "..\..\bin\password-saver-${ARCH}-installer.exe"
!endif
OutFile "${SETUP_OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\PasswordSaver"
VIProductVersion "${INFO_PRODUCTVERSION}.0"
VIFileVersion "${INFO_PRODUCTVERSION}.0"
VIAddVersionKey "ProductName" "${INFO_PRODUCTNAME}"
VIAddVersionKey "ProductVersion" "${INFO_PRODUCTVERSION}"
VIAddVersionKey "FileDescription" "PasswordSaver Standard Setup"
VIAddVersionKey "FileVersion" "${INFO_PRODUCTVERSION}"
VIAddVersionKey "LegalCopyright" "${INFO_COPYRIGHT}"
ManifestDPIAware true

!define MUI_ICON "..\icon.ico"
!define MUI_UNICON "..\icon.ico"
!define MUI_UNCONFIRMPAGE_TEXT_TOP "Закройте PasswordSaver перед удалением. Хранилища и локальные резервные копии останутся в папке $LOCALAPPDATA\PasswordSaver\vaults\default. Файлы в других папках, экспорты и данные частного реле сохранятся."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"

Function .onInit
    !insertmacro wails.checkArchitecture
    ; A fixed location keeps upgrades and per-user registration consistent.
    StrCpy $INSTDIR "$LOCALAPPDATA\Programs\PasswordSaver"
FunctionEnd

Section
    SetShellVarContext current
    !insertmacro wails.webview2runtime
    SetOutPath "$INSTDIR"
    SetOverwrite on
    ClearErrors
    !insertmacro wails.files
    IfErrors installError
    WriteUninstaller "$INSTDIR\uninstall.exe"
    IfErrors installError
    SetRegView 64
    WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${INFO_PRODUCTNAME}"
    WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${INFO_PRODUCTVERSION}"
    WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "Artem Dreiman"
    WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${PRODUCT_EXECUTABLE}"
    WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" "$\"$INSTDIR\uninstall.exe$\""
    WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" "$\"$INSTDIR\uninstall.exe$\" /S"
    WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
    WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
    CreateShortcut "$SMPROGRAMS\PasswordSaver.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}"
    CreateShortcut "$DESKTOP\PasswordSaver.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}"
    IfErrors installError
    Goto installDone
installError:
    MessageBox MB_OK|MB_ICONEXCLAMATION "Установка не завершена. Закройте PasswordSaver и повторите попытку." /SD IDOK
    SetErrorLevel 1
    Quit
installDone:
SectionEnd

Section "uninstall"
    SetShellVarContext current
    ClearErrors
    Delete "$INSTDIR\${PRODUCT_EXECUTABLE}"
    IfErrors uninstallError
    Delete "$SMPROGRAMS\PasswordSaver.lnk"
    Delete "$DESKTOP\PasswordSaver.lnk"
    IfErrors uninstallError
    SetRegView 64
    DeleteRegKey HKCU "${UNINST_KEY}"
    Delete "$INSTDIR\uninstall.exe"
    ; Leave any other files, even if saved next to the executable.
    RMDir "$INSTDIR"
    Goto uninstallDone
uninstallError:
    MessageBox MB_OK|MB_ICONEXCLAMATION "Удаление не завершено. Закройте PasswordSaver и повторите попытку." /SD IDOK
    SetErrorLevel 1
    Quit
uninstallDone:
SectionEnd
