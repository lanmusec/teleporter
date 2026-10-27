; tporter Windows installer hooks: register the LocalSystem capture service on
; install and remove it on uninstall. electron-builder's per-machine NSIS
; installer runs these macros elevated.

!macro customInstall
  IfFileExists "$INSTDIR\resources\net-helper\tporter-net-helper.exe" 0 tporterInstallNoHelper
  DetailPrint "Installing the tporter capture service..."
  nsExec::ExecToLog '"$INSTDIR\resources\net-helper\tporter-net-helper.exe" install-service'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION|MB_OK "The tporter capture service could not be installed (exit code $0). Start or repair it from Settings." /SD IDOK
  ${EndIf}
  Goto tporterInstallDone
tporterInstallNoHelper:
  DetailPrint "net-helper binary not found; skipping capture service installation"
tporterInstallDone:
!macroend

!macro customUnInstall
  ${IfNot} ${isUpdated}
    StrCpy $0 0
    ; The helper under $INSTDIR runs from outside the ProgramData root, so its
    ; uninstall path removes that root itself.
    IfFileExists "$INSTDIR\resources\net-helper\tporter-net-helper.exe" 0 tporterUninstallFallback
    DetailPrint "Removing the tporter capture service..."
    nsExec::ExecToLog '"$INSTDIR\resources\net-helper\tporter-net-helper.exe" uninstall-service'
    Pop $0
    Goto tporterUninstallDone

tporterUninstallFallback:
    ; NSIS 3.0.4 has no ProgramData constant; read the environment and fall
    ; back to the standard location under the Windows directory.
    ReadEnvStr $R0 "ProgramData"
    ${If} $R0 == ""
      StrCpy $R0 "$WINDIR\..\ProgramData"
    ${EndIf}
    IfFileExists "$R0\tporter\net-helper\bin\tporter-net-helper.exe" 0 tporterUninstallDone
    nsExec::ExecToLog '"$R0\tporter\net-helper\bin\tporter-net-helper.exe" uninstall-service'
    Pop $0
    RMDir /r "$R0\tporter\net-helper"

tporterUninstallDone:
    ${If} $0 != 0
      MessageBox MB_ICONEXCLAMATION|MB_OK "The tporter capture service could not be removed (exit code $0). Remove the tporter-net-helper service manually." /SD IDOK
    ${EndIf}
  ${EndIf}
!macroend
