;  Settings, paired devices and the sign-in live in %APPDATA%\FlowLink, which the stock
;  "Delete the application data" box does not touch (it only clears the bundle-id folders).
!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    SetShellVarContext current
    RMDir /r "$APPDATA\FlowLink"
  ${EndIf}
!macroend
