; Hooks for Tauri's NSIS template. Keep the mark at the start of this file: it
; tells NSIS that the Persian texts are UTF-8.

!define VEX_FARSI 1065

; Tauri runs both hooks before it closes a running Vex, which would leave Windows
; pointing at a proxy that is gone. The startup entry is removed by the
; uninstaller itself.
!macro VEX_RESTORE_PROXY
  ${If} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
    Push $0
    ClearErrors
    ExecWait '"$INSTDIR\${MAINBINARYNAME}.exe" --restore-proxy' $0
    ${If} ${Errors}
    ${OrIf} $0 <> 0
      ${If} $LANGUAGE = ${VEX_FARSI}
        MessageBox MB_OK|MB_ICONEXCLAMATION|MB_RIGHT|MB_RTLREADING "Vex نتوانست تنظیمات پروکسی ویندوز را به حالت قبل برگرداند. اگر بعد از این اینترنت نداشتید، در تنظیمات ویندوز به Network and internet و بعد Proxy بروید و پروکسی را خاموش کنید." /SD IDOK
      ${Else}
        MessageBox MB_OK|MB_ICONEXCLAMATION "Vex could not put your Windows proxy settings back. If you have no internet afterwards, turn the proxy off in Windows Settings, Network and internet, Proxy." /SD IDOK
      ${EndIf}
    ${EndIf}
    Pop $0
  ${EndIf}
!macroend

; Asks again, or stops the uninstall with every file still in place. A silent
; uninstall stops.
!macro VEX_RETRY_OR_ABORT ENGLISH PERSIAN
  ${If} $LANGUAGE = ${VEX_FARSI}
    ${If} ${Cmd} `MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION|MB_RIGHT|MB_RTLREADING "${PERSIAN}" /SD IDCANCEL IDCANCEL`
      Abort
    ${EndIf}
  ${Else}
    ${If} ${Cmd} `MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "${ENGLISH}" /SD IDCANCEL IDCANCEL`
      Abort
    ${EndIf}
  ${EndIf}
!macroend

; The helper is a service in Program Files with its own firewall rules, so
; removing it needs one Windows prompt. Vex shows it, and only if the helper was
; set up. It has to go first: the program that removes it is one of our files.
!macro VEX_REMOVE_HELPER
  ${If} $UpdateMode <> 1
    Push $0
    ${Do}
      ${If} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
        ClearErrors
        ExecWait '"$INSTDIR\${MAINBINARYNAME}.exe" --remove-helper' $0
        ${If} ${Errors}
          StrCpy $0 2
        ${EndIf}
      ${ElseIf} ${FileExists} "$PROGRAMFILES64\Vex Service\*.*"
        StrCpy $0 2
      ${Else}
        StrCpy $0 0
      ${EndIf}

      ${If} $0 = 0
        ${Break}
      ${ElseIf} $0 = 1
        !insertmacro VEX_RETRY_OR_ABORT \
          "Uninstalling also removes the Vex helper, the Windows service for Whole PC mode and phone sharing. Windows asks for your permission to do that.$\n$\nNothing has been removed yet. Choose Retry and approve it, or Cancel to keep Vex." \
          "با حذف Vex، سرویس کمکی آن هم حذف می‌شود؛ همان سرویس ویندوز که برای حالت «کل کامپیوتر» و اشتراک با گوشی نصب شده است. ویندوز برای این کار از شما اجازه می‌خواهد.$\n$\nهنوز چیزی حذف نشده است. Retry را بزنید و اجازه بدهید، یا با Cancel از حذف Vex منصرف شوید."
      ${Else}
        !insertmacro VEX_RETRY_OR_ABORT \
          "The Vex helper, a Windows service, could not be removed completely, so Vex is still installed.$\n$\nChoose Retry. If that does not help, choose Cancel, restart Windows and uninstall Vex again." \
          "سرویس کمکی Vex کامل حذف نشد، برای همین خود Vex هنوز نصب است.$\n$\nRetry را بزنید. اگر باز هم نشد، Cancel را بزنید، ویندوز را ری‌استارت کنید و دوباره Vex را حذف کنید."
      ${EndIf}
    ${Loop}
    Pop $0
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro VEX_RESTORE_PROXY
!macroend

; The proxy is restored last, after everything that can still be cancelled: a Vex the user keeps must not lose it. So the running-Vex question is asked here and Tauri's own finds nothing to ask about.
!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro VEX_REMOVE_HELPER
  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"
  !insertmacro VEX_RESTORE_PROXY
!macroend

; Tauri's "delete the application data" covers only its own folders. The servers
; and settings are in this one.
!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    SetShellVarContext current
    RMDir /r "$APPDATA\Vex"
  ${EndIf}
!macroend
