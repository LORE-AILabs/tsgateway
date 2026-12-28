package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/selfrestart"
)

func TestStateLockBlocksDuplicateStartup(t *testing.T) {
	if arg := os.Getenv("TSGATEWAY_TEST_STARTUP_ARG"); arg != "" {
		os.Args = []string{os.Args[0], arg}
		main()
		return
	}

	paths := config.BuildPaths(t.TempDir(), filepath.Join(t.TempDir(), "state"))
	lock, err := paths.LockState()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	for _, arg := range []string{"--console", "--init-token"} {
		t.Run(arg, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStateLockBlocksDuplicateStartup$")
			cmd.Env = append(os.Environ(), "TSGATEWAY_TEST_STARTUP_ARG="+arg,
				"TAILSCALE_GATEWAY_ROOT="+paths.RootDir, "TAILSCALE_GATEWAY_STATE="+paths.StateDir)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || !bytes.Contains(out, []byte("状態ディレクトリをロックできません")) {
				t.Fatalf("expected state lock failure, got %v: %s", err, out)
			}
			for _, path := range []string{paths.AppLogFile, paths.ConfigFile, paths.AuditLogFile, paths.MasterTokenFile} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("duplicate startup reached %s: %v", path, err)
				}
			}
		})
	}
}

func TestParentWaitGateAbortsBeforeInitOnFailure(t *testing.T) {
	waitCalled := false
	initReached := false
	wantErr := errors.New("timed out waiting for parent PID 42424")

	err := runParentWaitGate(42424, 2*time.Second, func(pid int, timeout time.Duration) error {
		waitCalled = true
		if pid != 42424 {
			t.Fatalf("unexpected pid=%d, want 42424", pid)
		}
		if timeout != 2*time.Second {
			t.Fatalf("unexpected timeout=%s, want 2s", timeout)
		}
		return wantErr
	}, func() error {
		initReached = true
		return nil
	})

	if !waitCalled {
		t.Fatal("expected waitFn to be called when waitPID > 0")
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected error %v, got %v", wantErr, err)
	}
	if initReached {
		t.Fatal("successor initialization must NEVER be reached when parent wait fails")
	}
}

func TestParentWaitGateProceedsOnSuccessAndNoWait(t *testing.T) {
	t.Run("wait succeeds", func(t *testing.T) {
		waitCalled := false
		initReached := false
		err := runParentWaitGate(51515, time.Second, func(pid int, _ time.Duration) error {
			waitCalled = true
			return nil
		}, func() error {
			initReached = true
			return nil
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !waitCalled || !initReached {
			t.Fatalf("expected waitCalled=true initReached=true, got %v %v", waitCalled, initReached)
		}
	})

	t.Run("no wait pid skips waitFn", func(t *testing.T) {
		initReached := false
		err := runParentWaitGate(0, time.Second, func(pid int, _ time.Duration) error {
			t.Fatalf("waitFn must not be called when waitPID <= 0 (got %d)", pid)
			return nil
		}, func() error {
			initReached = true
			return nil
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !initReached {
			t.Fatal("expected initReached=true when waitPID == 0")
		}
	})
}

func TestCLIHelpHidesInternalWaitPIDFlag(t *testing.T) {
	var buf bytes.Buffer
	_, err := parseCLI([]string{"-h"}, &buf)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp, got %v", err)
	}
	help := buf.String()
	if strings.Contains(help, selfrestart.WaitPIDFlag) {
		t.Fatalf("public CLI help must NOT expose %q, got:\n%s", selfrestart.WaitPIDFlag, help)
	}
	for _, pub := range []string{"-console", "-version", "-init-token", "-token-path"} {
		if !strings.Contains(help, pub) {
			t.Fatalf("expected public flag %q in CLI help, got:\n%s", pub, help)
		}
	}
}

func TestCLIStillParsesHiddenWaitPIDFlag(t *testing.T) {
	var buf bytes.Buffer
	opts, err := parseCLI([]string{"--console", "--" + selfrestart.WaitPIDFlag, "12345", "positional-tail"}, &buf)
	if err != nil {
		t.Fatalf("parseCLI failed: %v", err)
	}
	if !opts.consoleMode || opts.waitPID != 12345 {
		t.Fatalf("unexpected opts: %+v", opts)
	}
}

func TestApprovalIngressCLI(t *testing.T) {
	opts, err := parseCLI([]string{"approval-ingress"}, nil)
	if err != nil || opts != (cliOptions{approvalIngress: true}) {
		t.Fatalf("got %+v, %v", opts, err)
	}
	for _, args := range [][]string{{"approval-ingress", "-console"}, {"-console", "approval-ingress"}} {
		if _, err := parseCLI(args, nil); err == nil {
			t.Fatalf("expected error for %v", args)
		}
	}
	path := filepath.Join(t.TempDir(), "gateway.json")
	if err := runApprovalIngress(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ingress startup without gateway.json should fail: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runApprovalIngress(path); err == nil || !strings.Contains(err.Error(), "approval_ingress.enabled") {
		t.Fatalf("ingress startup with default configuration should fail: %v", err)
	}
}

func TestMasterStartupNoticeAndAudit(t *testing.T) {
	logger, err := audit.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	for _, result := range []auth.MasterLoadResult{auth.MasterLoaded, auth.MasterMigrated} {
		if msg := recordMasterStartup(logger, result); msg != "" {
			t.Fatalf("unexpected notice for %s: %s", result, msg)
		}
	}
	if msg := recordMasterStartup(logger, auth.MasterCreated); !strings.Contains(msg, "初回") || !strings.Contains(msg, "再生成") {
		t.Fatalf("incorrect creation notice: %s", msg)
	}
	if len(logger.Recent(10, "", "")) != 0 {
		t.Fatal("unexpected recovery event")
	}
	msg := recordMasterStartup(logger, auth.MasterRecovered)
	if strings.Contains(msg, "初回") || !strings.Contains(msg, "DPAPI") || !strings.Contains(msg, "再生成") || !strings.Contains(msg, "無効") {
		t.Fatalf("incorrect recovery notice: %s", msg)
	}
	events := logger.Recent(10, "lifecycle", "")
	if len(events) != 1 || events[0].Action != "master_token_dpapi_recovered" || !strings.Contains(events[0].Detail, "invalid_dpapi_data") {
		t.Fatalf("recovery event: %+v", events)
	}
}

func TestCLIRejectsInvalidRestartPID(t *testing.T) {
	for _, args := range [][]string{{"--wait-pid=0"}, {"--wait-pid=-1"}, {"--wait-pid=1", "--wait-pid=2"}} {
		if _, err := parseCLI(args, nil); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}
