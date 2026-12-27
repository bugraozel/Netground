; Probe an existing image for write access without modifying it. A mapped
; executable can outlive the main window. Share all access while probing.
!macro WaitForImage path
  ${Do}
    IfFileExists "${path}" +2 0
    ${ExitDo}
    System::Call 'kernel32::CreateFileW(w "${path}", i 0x40000000, i 7, p 0, i 3, i 0, p 0) p.r0'
    ${If} $0 != -1
      System::Call 'kernel32::CloseHandle(p r0)'
      ${ExitDo}
    ${EndIf}
    ${If} $1 = 0
      SetErrorLevel 32
      MessageBox MB_OK|MB_ICONSTOP "Close Netground and try again. File in use: ${path}" /SD IDOK
      Abort
    ${EndIf}
    Sleep 100
    IntOp $1 $1 - 1
  ${Loop}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Keep Tauri's running-app prompt before waiting for browser children.
  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"
  Push $0
  Push $1
  ; One shared 15-second budget. Abort before NSIS removes any files or
  ; registry entries so that a persistent lock leaves a retryable install.
  StrCpy $1 150
  !insertmacro WaitForImage "$INSTDIR\${MAINBINARYNAME}.exe"
  !insertmacro WaitForImage "$INSTDIR\gen\WebView2\msedgewebview2.exe"
  !insertmacro WaitForImage "$INSTDIR\gen\WebView2\msedge.dll"
  Pop $1
  Pop $0
!macroend
