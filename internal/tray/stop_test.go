package tray

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/shell"
)

func TestShellStopMessage(t *testing.T) {
	for _, tc := range []struct {
		res  shell.KillAllResult
		want string
	}{
		{shell.KillAllResult{RemainingTransfers: 2}, "停止未確認のジョブ 0 件、ファイル転送 2 件"},
		{shell.KillAllResult{RemainingJobIDs: []string{"id"}}, "停止未確認のジョブ 1 件、ファイル転送 0 件"},
		{shell.KillAllResult{AllTerminated: true}, "停止を確認しました"},
	} {
		if got := shellStopMessage("/manage・/shell", tc.res); !strings.Contains(got, tc.want) {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestStopNotifierPreWindowLatch(t *testing.T) {
	var postedHwnd atomic.Uintptr
	var postCount atomic.Int32
	var fallbackCount atomic.Int32

	n := newStopNotifier(
		func(hwnd uintptr) bool {
			postCount.Add(1)
			postedHwnd.Store(hwnd)
			return true
		},
		func() { fallbackCount.Add(1) },
		5,
		5*time.Millisecond,
	)

	// Stop requested BEFORE window exists must latch without posting.
	n.RequestStop()
	if postCount.Load() != 0 {
		t.Fatalf("expected 0 posts before AttachWindow, got %d", postCount.Load())
	}
	if !n.IsRequested() {
		t.Fatal("expected IsRequested() == true")
	}

	// Attaching the window must immediately deliver the latched stop notification.
	n.AttachWindow(0x1234)
	if postCount.Load() != 1 || postedHwnd.Load() != 0x1234 {
		t.Fatalf("expected 1 post to 0x1234 on AttachWindow, got count=%d hwnd=0x%x", postCount.Load(), postedHwnd.Load())
	}
	if fallbackCount.Load() != 0 {
		t.Fatalf("fallback must not run when post succeeded, got %d", fallbackCount.Load())
	}
}

func TestStopNotifierRetriesFailedPostAndSucceeds(t *testing.T) {
	var attempts atomic.Int32
	var fallbackCount atomic.Int32
	succeeded := make(chan struct{})

	n := newStopNotifier(
		func(hwnd uintptr) bool {
			if attempts.Add(1) < 3 {
				return false // simulate transient PostMessageW failure (e.g. queue full)
			}
			close(succeeded)
			return true
		},
		func() { fallbackCount.Add(1) },
		5,
		5*time.Millisecond,
	)

	n.AttachWindow(0x5678)
	n.RequestStop()

	select {
	case <-succeeded:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for retry to succeed (attempts=%d)", attempts.Load())
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts.Load())
	}
	time.Sleep(25 * time.Millisecond)
	if fallbackCount.Load() != 0 {
		t.Fatalf("fallback must not run after retry succeeded, got %d", fallbackCount.Load())
	}
}

func TestStopNotifierTriggersFallbackWhenAllPostsFail(t *testing.T) {
	var attempts atomic.Int32
	fallbackCh := make(chan struct{}, 2)

	n := newStopNotifier(
		func(hwnd uintptr) bool {
			attempts.Add(1)
			return false
		},
		func() { fallbackCh <- struct{}{} },
		4,
		5*time.Millisecond,
	)

	n.AttachWindow(0x9abc)
	n.RequestStop()

	select {
	case <-fallbackCh:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for fallback after exhausted retries (attempts=%d)", attempts.Load())
	}
	if attempts.Load() != 4 {
		t.Fatalf("expected 4 post attempts before fallback, got %d", attempts.Load())
	}
}

func TestStopNotifierMarkHandledCancelsRetriesAndFallback(t *testing.T) {
	var attempts atomic.Int32
	var fallbackCount atomic.Int32

	n := newStopNotifier(
		func(hwnd uintptr) bool {
			if attempts.Add(1) == 1 {
				return false
			}
			return false
		},
		func() { fallbackCount.Add(1) },
		10,
		15*time.Millisecond,
	)

	n.AttachWindow(0xdead)
	n.RequestStop()
	// Mark handled right after first failed post (simulating message loop observing IsRequested).
	n.MarkHandled()

	time.Sleep(80 * time.Millisecond)
	if fallbackCount.Load() != 0 {
		t.Fatalf("fallback must not run once handled, got %d", fallbackCount.Load())
	}
}
