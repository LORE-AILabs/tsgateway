//go:build windows

package tray

import (
	"errors"
	"fmt"
	"log"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/LORE-AILabs/tsgateway/internal/autostart"
	"github.com/LORE-AILabs/tsgateway/internal/config"
)

var (
	modUser32Tray     = syscall.NewLazyDLL("user32.dll")
	modShell32Tray    = syscall.NewLazyDLL("shell32.dll")
	modKernel32Tray   = syscall.NewLazyDLL("kernel32.dll")

	procRegisterClassExW     = modUser32Tray.NewProc("RegisterClassExW")
	procUnregisterClassW     = modUser32Tray.NewProc("UnregisterClassW")
	procCreateWindowExW      = modUser32Tray.NewProc("CreateWindowExW")
	procDestroyWindow        = modUser32Tray.NewProc("DestroyWindow")
	procDefWindowProcW       = modUser32Tray.NewProc("DefWindowProcW")
	procGetMessageW          = modUser32Tray.NewProc("GetMessageW")
	procTranslateMessage     = modUser32Tray.NewProc("TranslateMessage")
	procDispatchMessageW     = modUser32Tray.NewProc("DispatchMessageW")
	procPostQuitMessage      = modUser32Tray.NewProc("PostQuitMessage")
	procPostMessageW         = modUser32Tray.NewProc("PostMessageW")
	procRegisterWindowMsgW   = modUser32Tray.NewProc("RegisterWindowMessageW")
	procCreatePopupMenu      = modUser32Tray.NewProc("CreatePopupMenu")
	procAppendMenuW          = modUser32Tray.NewProc("AppendMenuW")
	procTrackPopupMenu       = modUser32Tray.NewProc("TrackPopupMenu")
	procDestroyMenu          = modUser32Tray.NewProc("DestroyMenu")
	procGetCursorPos         = modUser32Tray.NewProc("GetCursorPos")
	procSetForegroundWindow  = modUser32Tray.NewProc("SetForegroundWindow")
	procMessageBoxW          = modUser32Tray.NewProc("MessageBoxW")

	procShellNotifyIconW     = modShell32Tray.NewProc("Shell_NotifyIconW")
	procShellExecuteW        = modShell32Tray.NewProc("ShellExecuteW")

	procGetModuleHandleW     = modKernel32Tray.NewProc("GetModuleHandleW")
	procCreateMutexW         = modKernel32Tray.NewProc("CreateMutexW")
	procCloseHandleTray      = modKernel32Tray.NewProc("CloseHandle")
)

const (
	wmDestroy         = 0x0002
	wmClose           = 0x0010
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmApp             = 0x8000
	wmTrayCallback    = wmApp + 1
	wmAppRefresh      = wmApp + 2
	wmAppBalloon      = wmApp + 3
	wmAppStop         = wmApp + 4

	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010
	niifWarn   = 0x00000002

	mfString    = 0x00000000
	mfChecked   = 0x00000008
	mfSeparator = 0x00000800
	tpmReturn   = 0x0100
	tpmRightBtn = 0x0002

	errAlreadyExists = 183
	mbIconError      = 0x00000010
	mbIconInfo       = 0x00000040
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         winGUID
	hBalloonIcon     uintptr
}

type winPoint struct {
	X, Y int32
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      winPoint
}

// ShowMessageBox displays a native Windows modal dialog (for fatal startup notices).
func ShowMessageBox(title, text string, isError bool) {
	tPtr, _ := syscall.UTF16PtrFromString(title)
	mPtr, _ := syscall.UTF16PtrFromString(text)
	flags := uintptr(mbIconInfo)
	if isError {
		flags = mbIconError
	}
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), flags)
}

// AcquireSingleInstance creates a named Windows mutex preventing duplicate tray processes.
func AcquireSingleInstance() (func(), error) {
	name, _ := syscall.UTF16PtrFromString(`Local\tsgatewaySingleton`)
	h, _, err := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if h == 0 {
		return nil, err
	}
	if err == syscall.Errno(errAlreadyExists) {
		_, _, _ = procCloseHandleTray.Call(h)
		return nil, errors.New("already_running")
	}
	return func() { _, _, _ = procCloseHandleTray.Call(h) }, nil
}

// OpenShell opens a URL or local directory via Windows ShellExecuteW (no cmd.exe).
func OpenShell(target string) {
	verb, _ := syscall.UTF16PtrFromString("open")
	file, _ := syscall.UTF16PtrFromString(target)
	_, _, _ = procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), 0, 0, 1)
}

var (
	activeMu  sync.Mutex
	activeWin *winTray
)

type winTray struct {
	cb             Callbacks
	hwnd           uintptr
	hwndAtomic     atomic.Uintptr
	stop           *stopNotifier
	taskbarCreated uint32
	icons          iconSet
	balloonMu      sync.Mutex
	balloonTitle   string
	balloonText    string
	shutdownOnce   sync.Once
}

// New creates the native Windows system tray controller.
func New(cb Callbacks) App {
	t := &winTray{cb: cb}
	t.stop = newStopNotifier(
		func(h uintptr) bool {
			r1, _, _ := procPostMessageW.Call(h, wmAppStop, 0, 0)
			return r1 != 0
		},
		func() {
			log.Printf("ERROR: tray PostMessageW(WM_APP_STOP) failed after retries; invoking fallback shutdown")
			t.shutdownOnce.Do(func() {
				if t.cb.OnShutdown != nil {
					t.cb.OnShutdown()
				}
			})
			if h := t.hwndAtomic.Load(); h != 0 {
				_, _, _ = procPostMessageW.Call(h, wmClose, 0, 0)
			}
		},
		20,
		50*time.Millisecond,
	)
	return t
}

func (t *winTray) Refresh() {
	if h := t.hwndAtomic.Load(); h != 0 {
		_, _, _ = procPostMessageW.Call(h, wmAppRefresh, 0, 0)
	}
}

func (t *winTray) Notify(title, msg string) {
	t.balloonMu.Lock()
	t.balloonTitle = title
	t.balloonText = msg
	t.balloonMu.Unlock()
	if h := t.hwndAtomic.Load(); h != 0 {
		_, _, _ = procPostMessageW.Call(h, wmAppBalloon, 0, 0)
	}
}

func (t *winTray) Stop() {
	t.stop.RequestStop()
}

func (t *winTray) Run() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	activeMu.Lock()
	activeWin = t
	activeMu.Unlock()
	defer func() {
		activeMu.Lock()
		if activeWin == t {
			activeWin = nil
		}
		activeMu.Unlock()
	}()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := syscall.UTF16PtrFromString("tsgatewayTrayWindow")
	tcName, _ := syscall.UTF16PtrFromString("TaskbarCreated")
	tc, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(tcName)))
	t.taskbarCreated = uint32(tc)
	t.icons = buildIcons()
	defer t.icons.destroy()

	wndProc := syscall.NewCallback(trayWndProc)
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     hInst,
		lpszClassName: className,
	}
	if atom, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
		return fmt.Errorf("RegisterClassExW: %w", err)
	}
	defer procUnregisterClassW.Call(uintptr(unsafe.Pointer(className)), hInst)

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(className)),
		0, 0, 0, 0, 0, 0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW: %w", err)
	}
	t.hwnd = hwnd
	t.hwndAtomic.Store(hwnd)
	defer t.hwndAtomic.Store(0)

	// Retry adding icon briefly in case Explorer shell is still initializing at Windows sign-in.
	deadline := time.Now().Add(15 * time.Second)
	added := false
	for time.Now().Before(deadline) {
		if t.updateIcon(nimAdd, "", "") {
			added = true
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !added {
		_, _, _ = procDestroyWindow.Call(hwnd)
		return errors.New("Windows could not register the notification icon")
	}

	// Attach window to stopNotifier after icon registration so any pre-window Stop()
	// latch is delivered with PostMessageW result checking and retry.
	t.stop.AttachWindow(hwnd)
	defer t.stop.DetachWindow()

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
		if t.stop.IsRequested() && !t.stop.IsHandled() {
			t.gracefulExit()
		}
	}
	return nil
}

func (t *winTray) openAdmin() {
	if t.cb.OpenAdminURL == nil {
		return
	}
	link, err := t.cb.OpenAdminURL()
	if err != nil {
		ShowMessageBox(config.AppName, "管理画面のログインリンクを作成できませんでした。", true)
		return
	}
	OpenShell(link)
}

func trayWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	activeMu.Lock()
	t := activeWin
	activeMu.Unlock()
	if t == nil {
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	}

	switch msg {
	case wmTrayCallback:
		switch uint32(lParam) {
		case wmRButtonUp:
			t.showMenu()
		case wmLButtonDblClk:
			t.openAdmin()
		}
		return 0
	case wmAppRefresh:
		t.updateIcon(nimModify, "", "")
		return 0
	case wmAppBalloon:
		t.balloonMu.Lock()
		title, text := t.balloonTitle, t.balloonText
		t.balloonMu.Unlock()
		t.updateIcon(nimModify, title, text)
		return 0
	case wmAppStop, wmClose:
		t.gracefulExit()
		return 0
	case wmQueryEndSession:
		return 1 // Allow Windows sign-out / restart cleanly.
	case wmEndSession:
		if wParam != 0 {
			t.gracefulExit()
		}
		return 0
	case wmDestroy:
		t.removeIcon()
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	default:
		if t.taskbarCreated != 0 && msg == t.taskbarCreated {
			t.updateIcon(nimAdd, "", "")
			return 0
		}
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	}
}

func (t *winTray) gracefulExit() {
	t.stop.MarkHandled()
	// Shut down servers FIRST (bounded timeout), THEN remove icon so the process never ghosts invisibly!
	t.shutdownOnce.Do(func() {
		if t.cb.OnShutdown != nil {
			t.cb.OnShutdown()
		}
	})
	if t.hwnd != 0 {
		_, _, _ = procDestroyWindow.Call(t.hwnd)
	}
}

func copyUTF16(dst []uint16, s string) {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return
	}
	if len(u) > len(dst) {
		u = u[:len(dst)]
		u[len(dst)-1] = 0
	}
	copy(dst, u)
}

func (t *winTray) updateIcon(action uint32, balloonTitle, balloonText string) bool {
	snap := t.cb.Manager.Snapshot()

	icon := t.icons.forSnapshot(snap)
	shellEnabled := snap.Shell != nil && snap.Shell.Enabled
	shellPending := snap.Shell != nil && snap.Shell.PendingRequest != nil
	shellUnconfirmed := snap.Shell != nil && snap.Shell.UnconfirmedStopCount > 0
	var lines []string
	lines = append(lines, config.AppName)
	if snap.Shell != nil {
		switch {
		case snap.Shell.LoadError != "":
			lines = append(lines, "シェル設定の読み込みエラー")
		case snap.Shell.WorkDir.Failure != nil:
			lines = append(lines, "作業ディレクトリ検証エラー")
		case snap.Shell.BackendFailed:
			lines = append(lines, "シェルの検証・起動エラー")
		case snap.Shell.StartingCount > 0:
			lines = append(lines, fmt.Sprintf("SHELL 起動中: %d件", snap.Shell.StartingCount))
		}
	}
	if snap.StorageFailure != "" {
		lines = append(lines, "保存・削除エラー")
	}
	if shellUnconfirmed {
		lines = append(lines, fmt.Sprintf("⚠ SHELL停止未確認: %d件（自動再試行中）", snap.Shell.UnconfirmedStopCount))
	}
	if !shellEnabled && snap.Shell != nil && snap.Shell.ActiveTransfers > 0 {
		lines = append(lines, fmt.Sprintf("⚠ ファイル転送の停止未確認: %d件", snap.Shell.ActiveTransfers))
	}
	if shellEnabled {
		lines = append(lines, fmt.Sprintf("⚠ SHELL: ON (実行中%d / 常駐%d)", snap.Shell.ActiveExecCount, snap.Shell.BackgroundCount))
	}
	if shellPending {
		lines = append(lines, "⚠ SHELL承認待ち: 1件")
	}
	if snap.RemoteConfigEnabled {
		lines = append(lines, "Muse設定受付: ON (明示停止まで有効)")
	}
	if snap.PendingManageRequest != nil {
		lines = append(lines, "Muse設定承認待ち: 1件")
	}
	tip := strings.Join(lines, "\n")

	var data notifyIconDataW
	data.cbSize = uint32(unsafe.Sizeof(data))
	data.hWnd = t.hwnd
	data.uID = 1
	data.uFlags = nifMessage | nifIcon | nifTip
	data.uCallbackMessage = wmTrayCallback
	data.hIcon = icon
	copyUTF16(data.szTip[:], tip)

	if balloonText != "" {
		data.uFlags |= nifInfo
		if balloonTitle == "" {
			balloonTitle = config.AppName
		}
		copyUTF16(data.szInfoTitle[:], balloonTitle)
		copyUTF16(data.szInfo[:], balloonText)
		data.dwInfoFlags = niifWarn
	}

	ret, _, _ := procShellNotifyIconW.Call(uintptr(action), uintptr(unsafe.Pointer(&data)))
	return ret != 0
}

func (t *winTray) removeIcon() {
	var data notifyIconDataW
	data.cbSize = uint32(unsafe.Sizeof(data))
	data.hWnd = t.hwnd
	data.uID = 1
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&data)))
}

func (t *winTray) showMenu() {
	snap := t.cb.Manager.Snapshot()
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	appendItem := func(flags uintptr, id uintptr, label string) {
		if flags == mfSeparator {
			_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
			return
		}
		ptr, _ := syscall.UTF16PtrFromString(label)
		_, _, _ = procAppendMenuW.Call(hMenu, flags, id, uintptr(unsafe.Pointer(ptr)))
	}

	if snap.Shell != nil && snap.Shell.PendingRequest != nil {
		preview := truncateRunes(snap.Shell.PendingRequest.Reason, 22)
		appendItem(mfString, 210, fmt.Sprintf("⚠ /shell を承認（全 shell トークン・予定操作に限定せず）: %s", preview))
		appendItem(mfString, 211, "承認待ち (/shell) を却下")
	}
	if snap.Shell != nil && snap.Shell.Enabled {
		appendItem(mfChecked, 212, fmt.Sprintf("⚠ シェル (/shell) を OFF にして全停止を要求（実行中%d/常駐%d）", snap.Shell.ActiveExecCount, snap.Shell.BackgroundCount))
	} else if snap.Shell != nil && snap.Shell.UnconfirmedStopCount > 0 {
		appendItem(mfString, 212, fmt.Sprintf("⚠ シェル停止未確認 %d件 — 今すぐ再 Kill を試行", snap.Shell.UnconfirmedStopCount))
	}
	if snap.PendingManageRequest != nil {
		preview := truncateRunes(snap.PendingManageRequest.Reason, 22)
		appendItem(mfString, 208, fmt.Sprintf("/manage を承認（* も通常管理可）: %s", preview))
		appendItem(mfString, 209, "承認待ち (/manage) を却下")
	}
	remoteFlag := uintptr(mfString)
	remoteLabel := "Muse 設定受付（/manage）を開始"
	if snap.RemoteConfigEnabled {
		remoteFlag = mfChecked
		remoteLabel = "Muse 設定受付（/manage）を停止"
	}
	appendItem(remoteFlag, 207, remoteLabel)
	appendItem(mfString, 200, "/manage・/shell を即停止（Panic OFF）")
	appendItem(mfString, 202, "管理画面を開く…")
	appendItem(mfSeparator, 0, "")

	autoFlag := uintptr(mfString)
	if autostart.Enabled() {
		autoFlag = mfChecked
	}
	appendItem(autoFlag, 204, "Windows サインイン時に起動")
	appendItem(mfString, 205, "データ・ログフォルダを開く")
	appendItem(mfString, 206, "終了")

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(t.hwnd)
	cmd, _, _ := procTrackPopupMenu.Call(hMenu, tpmReturn|tpmRightBtn, uintptr(pt.X), uintptr(pt.Y), 0, t.hwnd, 0)
	_, _, _ = procPostMessageW.Call(t.hwnd, 0, 0, 0)

	switch {
	case cmd == 210 && snap.Shell != nil && snap.Shell.PendingRequest != nil:
		if _, err := t.cb.Manager.ApproveShellRequestLocally(snap.Shell.PendingRequest.ID, "local-tray"); err != nil {
			ShowMessageBox(config.AppName, err.Error(), true)
		}
	case cmd == 211 && snap.Shell != nil && snap.Shell.PendingRequest != nil:
		if _, err := t.cb.Manager.RejectShellRequest(snap.Shell.PendingRequest.ID, "local-tray", "", ""); err != nil {
			ShowMessageBox(config.AppName, err.Error(), true)
		}
	case cmd == 212:
		res, _ := t.cb.Manager.ToggleShellDetailed(false)
		t.Notify(config.AppName, shellStopMessage("/shell", res))
	case cmd == 208 && snap.PendingManageRequest != nil:
		if _, err := t.cb.Manager.ApproveManageRequest(snap.PendingManageRequest.ID, "local-tray", ""); err != nil {
			ShowMessageBox(config.AppName, err.Error(), true)
		}
	case cmd == 209 && snap.PendingManageRequest != nil:
		if _, err := t.cb.Manager.RejectManageRequest(snap.PendingManageRequest.ID, "local-tray", "", ""); err != nil {
			ShowMessageBox(config.AppName, err.Error(), true)
		}
	case cmd == 207:
		_ = t.cb.Manager.ToggleRemoteConfig(!snap.RemoteConfigEnabled)
		if !snap.RemoteConfigEnabled {
			t.Notify(config.AppName, "Muse からの設定変更受付を ON にしました（明示停止まで有効）。")
		} else {
			t.Notify(config.AppName, "Muse からの設定変更受付を停止しました。")
		}
	case cmd == 200:
		res := t.cb.Manager.PanicOffExperimental()
		t.Notify(config.AppName, shellStopMessage("/manage・/shell", res))
	case cmd == 202:
		t.openAdmin()
	case cmd == 204:
		if err := autostart.Set(!autostart.Enabled()); err != nil {
			ShowMessageBox(config.AppName, "自動起動の設定に失敗しました: "+err.Error(), true)
		}
	case cmd == 205:
		if t.cb.LogDir != "" {
			OpenShell(t.cb.LogDir)
		}
	case cmd == 206:
		t.gracefulExit()
	}
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
