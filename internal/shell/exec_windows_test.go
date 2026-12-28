//go:build windows

package shell

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

func TestWindowsTokenQueriesAndSameAccountDenial(t *testing.T) {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	groups, err := readTokenEntries[syscall.SIDAndAttributes](token, syscall.TokenGroups)
	if err != nil || len(groups) == 0 {
		t.Fatalf("current token groups = %d, error = %v", len(groups), err)
	}
	for _, group := range groups {
		if _, err := group.Sid.String(); err != nil {
			t.Fatal(err)
		}
	}
	privileges, err := readTokenEntries[tokenPrivilege](token, syscall.TokenPrivileges)
	if err != nil {
		t.Fatal(err)
	}
	for _, privilege := range privileges {
		if _, err := tokenPrivilegeName(privilege); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := readTokenEntries[tokenPrivilege](0, syscall.TokenPrivileges); err == nil {
		t.Fatal("queried an invalid token")
	}
	if err := checkSuspendedProcessToken(0, ""); err == nil {
		t.Fatal("accepted an invalid process handle")
	}
	current, err := syscall.GetCurrentProcess()
	if err != nil {
		t.Fatal(err)
	}
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkSuspendedProcessToken(current, sid); err == nil {
		t.Fatal("accepted the gateway account as the dedicated account")
	}
}

func TestTerminateSuspendedRequiresConfirmedExit(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createSuspended}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	// A synchronization-only handle cannot terminate the suspended child.
	waitOnly, err := syscall.OpenProcess(syscall.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(waitOnly)
	if err := terminateSuspended(waitOnly); !errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
		t.Fatalf("unconfirmed termination: %v", err)
	}
	process, err := syscall.OpenProcess(syscall.SYNCHRONIZE|syscall.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(process)
	if err := terminateSuspended(process); err != nil {
		t.Fatal(err)
	}
	if err := terminateSuspended(waitOnly); err != nil {
		t.Fatalf("already signaled child: %v", err)
	}
}
