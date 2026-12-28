package tray

import (
	"sync"
	"sync/atomic"
	"time"
)

// stopNotifier coordinates tray shutdown notifications across goroutines so that:
//   - Stop() called before window creation is latched and delivered on AttachWindow().
//   - PostMessageW failures are checked and retried with bounded attempts.
//   - If delivery still fails after retries and the UI loop has not handled stop,
//     onFallback runs once so shutdown is never wedged permanently.
type stopNotifier struct {
	hwnd         atomic.Uintptr
	requested    atomic.Bool
	handled      atomic.Bool
	delivering   atomic.Bool
	fallbackOnce sync.Once

	post        func(hwnd uintptr) bool
	onFallback  func()
	maxAttempts int
	retryDelay  time.Duration
}

func newStopNotifier(post func(hwnd uintptr) bool, onFallback func(), maxAttempts int, retryDelay time.Duration) *stopNotifier {
	if maxAttempts <= 0 {
		maxAttempts = 20
	}
	if retryDelay <= 0 {
		retryDelay = 50 * time.Millisecond
	}
	return &stopNotifier{
		post:        post,
		onFallback:  onFallback,
		maxAttempts: maxAttempts,
		retryDelay:  retryDelay,
	}
}

func (n *stopNotifier) RequestStop() {
	n.requested.Store(true)
	if h := n.hwnd.Load(); h != 0 {
		n.startDelivery()
	}
}

func (n *stopNotifier) AttachWindow(hwnd uintptr) {
	n.hwnd.Store(hwnd)
	if hwnd != 0 && n.requested.Load() && !n.handled.Load() {
		n.startDelivery()
	}
}

func (n *stopNotifier) DetachWindow() {
	n.hwnd.Store(0)
}

func (n *stopNotifier) MarkHandled() {
	n.handled.Store(true)
}

func (n *stopNotifier) IsRequested() bool { return n.requested.Load() }
func (n *stopNotifier) IsHandled() bool   { return n.handled.Load() }

func (n *stopNotifier) startDelivery() {
	if n.handled.Load() {
		return
	}
	if !n.delivering.CompareAndSwap(false, true) {
		return
	}
	if n.tryPostOnce() {
		n.delivering.Store(false)
		return
	}
	go func() {
		defer n.delivering.Store(false)
		for attempt := 1; attempt < n.maxAttempts; attempt++ {
			if n.handled.Load() {
				return
			}
			time.Sleep(n.retryDelay)
			if n.handled.Load() {
				return
			}
			if n.tryPostOnce() {
				return
			}
		}
		if !n.handled.Load() && n.onFallback != nil {
			n.fallbackOnce.Do(n.onFallback)
		}
	}()
}

func (n *stopNotifier) tryPostOnce() bool {
	if n.handled.Load() {
		return true
	}
	h := n.hwnd.Load()
	if h == 0 || n.post == nil {
		return false
	}
	return n.post(h)
}
