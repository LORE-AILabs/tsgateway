package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/LORE-AILabs/tsgateway/internal/admin"
	"github.com/LORE-AILabs/tsgateway/internal/audit"
	"github.com/LORE-AILabs/tsgateway/internal/auth"
 "github.com/LORE-AILabs/tsgateway/internal/autostart"
	"github.com/LORE-AILabs/tsgateway/internal/config"
	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
	"github.com/LORE-AILabs/tsgateway/internal/gateway"
	"github.com/LORE-AILabs/tsgateway/internal/ingress"
	"github.com/LORE-AILabs/tsgateway/internal/selfrestart"
	"github.com/LORE-AILabs/tsgateway/internal/tray"
	"golang.org/x/term"
)

var version = "dev"

type appLog struct {
	mu   sync.Mutex
	path string
	file *os.File
	size int64
}

func (l *appLog) open() error {
	f, err := fsutil.OpenPrivateFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return err
	}
	stat, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.file, l.size = f, stat.Size()
	return nil
}

func (l *appLog) Write(data []byte) (n int, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	defer func() {
		if err != nil {
			fsutil.RecordStorageFailure("gateway log write or rotation failed")
		}
	}()
	if l.file == nil {
		if err = l.open(); err != nil {
			return 0, err
		}
	}
	if l.size+int64(len(data)) > 256*1024 {
		err = l.file.Close()
		l.file = nil
		if err != nil {
			return 0, err
		}
		if err = fsutil.RotateLog(l.path, 1); err != nil {
			return 0, err
		}
		if err = l.open(); err != nil {
			return 0, err
		}
	}
	n, err = l.file.Write(data)
	l.size += int64(n)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return n, err
}

func (l *appLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	return l.file.Close()
}

func setupAppLogger(logPath string, toStdout bool) (*appLog, error) {
	if err := fsutil.EnsurePrivateDir(filepath.Dir(logPath)); err != nil {
		return nil, err
	}
	f := &appLog{path: logPath}
	if err := f.open(); err != nil {
		return nil, err
	}
	if toStdout {
		log.SetOutput(io.MultiWriter(os.Stderr, f))
	} else {
		log.SetOutput(f)
	}
	log.SetFlags(log.LstdFlags | log.LUTC)
	return f, nil
}

func failGUI(console bool, msg string) {
	log.Printf("ERROR: %s", msg)
	if !console && runtime.GOOS == "windows" {
		tray.ShowMessageBox(config.AppName, msg, true)
	} else {
		fmt.Fprintln(os.Stderr, msg)
	}
	os.Exit(1)
}

// runParentWaitGate ensures a self-restart successor confirms parent process exit
// BEFORE opening shared logs, acquiring locks, loading config/state, or binding ports.
// If waiting for the parent fails, proceed is never invoked and the error is returned.
func runParentWaitGate(
	waitPID int,
	timeout time.Duration,
	waitFn func(int, time.Duration) error,
	proceed func() error,
) error {
	if waitPID > 0 {
		if err := waitFn(waitPID, timeout); err != nil {
			return err
		}
	}
	return proceed()
}

type cliOptions struct {
	approvalIngress bool
	consoleMode     bool
	initToken       bool
	tokenPath       bool
	showVersion     bool
	waitPID         int
}

// parseCLI parses command-line arguments using a FlagSet whose public Usage output
// intentionally omits the internal self-restart wait flag (F12).
func parseCLI(args []string, stderr io.Writer) (cliOptions, error) {
	if stderr == nil {
		stderr = io.Discard
	}
	if len(args) > 0 && args[0] == "approval-ingress" {
		if len(args) != 1 {
			err := errors.New("usage: tsgateway approval-ingress")
			fmt.Fprintln(stderr, err)
			return cliOptions{}, err
		}
		return cliOptions{approvalIngress: true}, nil
	}
	fs := flag.NewFlagSet(config.AppName, flag.ContinueOnError)
	fs.SetOutput(stderr)

	var opts cliOptions
	fs.BoolVar(&opts.consoleMode, "console", false, "Run in foreground console mode without Windows tray.")
	fs.BoolVar(&opts.initToken, "init-token", false, "Create the master Bearer token once if absent.")
	fs.BoolVar(&opts.tokenPath, "token-path", false, "Print the path of the active master token file.")
	fs.BoolVar(&opts.showVersion, "version", false, "Print version and exit.")
	// Hidden internal flag passed only by self-restart handoff; excluded from public Usage output.
	fs.Func(selfrestart.WaitPIDFlag, "", func(value string) error {
		pid, err := strconv.Atoi(value)
		if err != nil || pid <= 0 || opts.waitPID != 0 {
			return errors.New("invalid restart parent PID")
		}
		opts.waitPID = pid
		return nil
	})

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage of %s:\n", config.AppName)
		fmt.Fprintln(stderr, "  approval-ingress   Run the separate Tailscale approval ingress.")
		fs.VisitAll(func(f *flag.Flag) {
			if f.Name == selfrestart.WaitPIDFlag {
				return
			}
			typeName, usage := flag.UnquoteUsage(f)
			line := "  -" + f.Name
			if len(typeName) > 0 {
				line += " " + typeName
			}
			if len(line) <= 4 {
				line += "\t"
			} else {
				line += "\n    \t"
			}
			line += strings.ReplaceAll(usage, "\n", "\n    \t")
			fmt.Fprintln(stderr, line)
		})
	}

	if err := fs.Parse(args); err != nil {
		return cliOptions{}, err
	}
	for _, arg := range fs.Args() {
		if arg == "approval-ingress" {
			err := errors.New("approval-ingress must be the only argument")
			fmt.Fprintln(stderr, err)
			return cliOptions{}, err
		}
	}
	return opts, nil
}

func main() {
	fsutil.OnPrivateDirWarning = func(dir string, err error) {
		log.Printf("WARNING: retaining existing DACL for %q after protection failed: %v", dir, err)
	}

	// Capture the canonical executable path and original arguments at startup before any in-place binary replacement.
	startupExePath, exeErr := selfrestart.CaptureExecutablePath()
	origArgs := append([]string(nil), os.Args[1:]...)

	opts, err := parseCLI(origArgs, os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}

	if opts.showVersion {
		fmt.Printf("%s %s (%s/%s)\n", config.AppName, version, runtime.GOOS, runtime.GOARCH)
		return
	}

	paths := config.ResolvePaths()
	if opts.approvalIngress {
		if err := runApprovalIngress(paths.ConfigFile); err != nil {
			fmt.Fprintf(os.Stderr, "approval-ingress: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if opts.tokenPath || opts.initToken {
		if err := paths.MigrateState(); err != nil {
			failGUI(true, fmt.Sprintf("State migration failed: %v", err))
		}
	}
	if opts.tokenPath {
		fmt.Println(paths.MasterTokenFile)
		return
	}
	if opts.initToken {
		lock := lockStateOrExit(paths, true)
		defer lock.Close()
		token, err := auth.InitMasterToken(paths.MasterTokenFile)
		if err != nil {
			if os.IsExist(err) {
				fmt.Fprintln(os.Stderr, "Existing master token was retained:", paths.MasterTokenFile)
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "Failed to initialize token: %v\n", err)
			os.Exit(2)
		}
		fmt.Println("Master token (shown once):", token)
		return
	}

	// On self-restart handoff, wait for the exiting parent process BEFORE opening shared logs,
	// acquiring the single-instance mutex, loading mutable state, or binding the listen port.
	// If waiting fails, abort immediately so the successor never races the still-running parent.
	if err := runParentWaitGate(opts.waitPID, 30*time.Second, selfrestart.WaitForProcessExit, func() error {
		runInitialized(startupExePath, exeErr, origArgs, paths, opts.consoleMode, opts.waitPID)
		return nil
	}); err != nil {
		fmt.Fprintf(os.Stderr, "self-restart handoff aborted: failed waiting for parent PID %d: %v\n", opts.waitPID, err)
		os.Exit(1)
	}
}

func runApprovalIngress(configFile string) error {
	cfg, err := config.LoadGatewayConfig(configFile)
	if err != nil {
		return fmt.Errorf("load %s: %w", configFile, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return ingress.Run(ctx, cfg.ApprovalIngress)
}

func recordMasterStartup(auditLog *audit.Logger, result auth.MasterLoadResult) string {
	switch result {
	case auth.MasterCreated:
		return "マスタートークンを初回作成しました。利用するには管理画面で「再生成」してください。"
	case auth.MasterRecovered:
		auditLog.Record(audit.Event{
			Kind: "lifecycle", Action: "master_token_dpapi_recovered",
			Detail: "reason=invalid_dpapi_data backup_created=true rotation_required=true",
		})
		return "DPAPI データが不正なため、元ファイルを退避しマスタートークンを再発行しました。旧トークンは無効です。管理画面で「再生成」し、接続先の設定を更新してください。"
	default:
		return ""
	}
}

func lockStateOrExit(paths config.Paths, consoleMode bool) *os.File {
	lock, err := paths.LockState()
	if err != nil {
		failGUI(consoleMode, fmt.Sprintf("状態ディレクトリをロックできません。tsgateway が既に起動していないか確認してください。\n%v", err))
	}
	return lock
}

func runInitialized(
	startupExePath string,
	exeErr error,
	origArgs []string,
	paths config.Paths,
	consoleMode bool,
	waitPID int,
) {
	if err := paths.MigrateState(); err != nil {
		failGUI(consoleMode, fmt.Sprintf("State migration failed: %v", err))
	}
	lock := lockStateOrExit(paths, consoleMode)
	defer lock.Close()

	// Audit fix: initialize logging BEFORE loading config/token/binding ports so EVERY startup failure is logged!
	logFile, err := setupAppLogger(paths.AppLogFile, consoleMode)
	if err != nil {
		failGUI(consoleMode, fmt.Sprintf("ゲートウェイログを開けません:\n%v", err))
	}
	defer logFile.Close()
	if waitPID > 0 {
		log.Printf("Self-restart handoff: parent PID %d exited; starting successor PID %d (version=%s)", waitPID, os.Getpid(), version)
	}

	// Prevent duplicate tray instances on Windows (retry briefly during self-restart handoff).
	if !consoleMode && runtime.GOOS == "windows" {
		var releaseMutex func()
		var mutexErr error
		if waitPID > 0 {
			deadline := time.Now().Add(10 * time.Second)
			for {
				releaseMutex, mutexErr = tray.AcquireSingleInstance()
				if mutexErr == nil || time.Now().After(deadline) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		} else {
			releaseMutex, mutexErr = tray.AcquireSingleInstance()
		}
		if mutexErr != nil {
			failGUI(false, "tsgateway は既に起動しています。タスクバー右下の通知領域を確認してください。")
		}
		defer releaseMutex()
	}

	cfg, err := paths.LoadGatewayConfigForStartup()
	if err != nil {
		failGUI(consoleMode, fmt.Sprintf("設定ファイル (%s) を読み込めません:\n%v", paths.ConfigFile, err))
	}

	auditLog, err := audit.Open(paths.AuditLogFile)
	if err != nil {
		failGUI(consoleMode, fmt.Sprintf("監査ログを開けません:\n%v", err))
	}
	defer auditLog.Close()

	authMgr, masterResult, err := auth.NewManager(paths.MasterTokenFile, paths.ScopedTokensFile, cfg.Security.AllowedTailscaleUsers, true)
	if err != nil {
		failGUI(consoleMode, fmt.Sprintf("トークンを読み込めません (%s):\n%v", paths.MasterTokenFile, err))
	}
	masterNotice := recordMasterStartup(auditLog, masterResult)
	authMgr.SetApproverTailscaleUsers(cfg.Security.ApproverTailscaleUsers)

	mgr, err := gateway.NewManagerWithOptions(paths, cfg, authMgr, auditLog, gateway.ManagerOptions{
		SelfRestart: waitPID > 0,
	})
	if err != nil {
		failGUI(consoleMode, fmt.Sprintf("ゲートウェイ初期化に失敗しました:\n%v", err))
	}
	mgr.SetVersion(version)
	if err := autostart.Migrate(); err != nil {
		log.Printf("Windows sign-in migration failed: %v", err)
	}

	var gwSrv *gateway.Server
	if waitPID > 0 {
		deadline := time.Now().Add(15 * time.Second)
		for {
			gwSrv, err = gateway.NewServer(mgr, cfg.Port)
			if err == nil || time.Now().After(deadline) {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
	} else {
		gwSrv, err = gateway.NewServer(mgr, cfg.Port)
	}
	if err != nil {
		mgr.Close()
		if cfg.ApprovalAttestedListener.Enabled {
			failGUI(consoleMode, fmt.Sprintf("ゲートウェイのリスナーを起動できません:\n%v", err))
		}
		failGUI(consoleMode, fmt.Sprintf("ポート 127.0.0.1:%d を開けません。既に起動しているプロセスがないか確認してください。\n(%v)", cfg.Port, err))
	}

	admSrv, err := admin.NewServer(mgr, version)
	if err != nil {
		_ = gwSrv.Shutdown(context.Background())
		mgr.Close()
		failGUI(consoleMode, fmt.Sprintf("ローカル管理画面サーバーを起動できません:\n%v", err))
	}

	monCtx, monCancel := context.WithCancel(context.Background())
	mgr.StartMonitor(monCtx)

	var shutdownOnce sync.Once
	shutdown := func() {
		shutdownOnce.Do(func() {
			mgr.SetReady(false)
			monCancel()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			stop := mgr.CloseDetailed()
			httpErr := errors.Join(admSrv.Shutdown(ctx), gwSrv.Shutdown(ctx))
			if httpErr != nil || !stop.AllTerminated {
				detail := fmt.Sprintf("http=%v remaining_jobs=%v transfers=%d", httpErr, stop.RemainingJobIDs, stop.RemainingTransfers)
				auditLog.Record(audit.Event{Kind: "lifecycle", Action: "gateway_stop_incomplete", Detail: detail})
				log.Printf("%s stop incomplete: %s", config.AppName, detail)
				return
			}
			auditLog.Record(audit.Event{Kind: "lifecycle", Action: "gateway_stopped"})
			log.Printf("%s stopped cleanly", config.AppName)
		})
	}

	useConsole := consoleMode || runtime.GOOS != "windows"
	var (
		stopCh      chan struct{}
		stopOnce    sync.Once
		app         tray.App
		requestExit func()
	)
	if useConsole {
		stopCh = make(chan struct{})
		requestExit = func() {
			stopOnce.Do(func() { close(stopCh) })
		}
	} else {
		app = tray.New(tray.Callbacks{
			Manager:      mgr,
			OpenAdminURL: admSrv.IssueLoginURL,
			OnShutdown:   shutdown,
			LogDir:       paths.StateDir,
		})
		mgr.SetHooks(
			func(title, msg string) { app.Notify(title, msg) },
			func() { app.Refresh() },
		)
		requestExit = func() {
			app.Stop()
		}
	}

	mgr.SetRestartHooks(gateway.RestartHooks{
		Spawn: func() (gateway.RestartSpawnResult, error) {
			exePath := startupExePath
			if exePath == "" {
				if exeErr != nil {
					return gateway.RestartSpawnResult{}, exeErr
				}
				var err error
				exePath, err = selfrestart.CaptureExecutablePath()
				if err != nil {
					return gateway.RestartSpawnResult{}, err
				}
			}
			childArgs := selfrestart.BuildChildArgs(origArgs, os.Getpid())
			res, err := selfrestart.Spawn(selfrestart.SpawnConfig{
				ExePath:     exePath,
				Args:        childArgs,
				ConsoleMode: useConsole,
			})
			if err != nil {
				log.Printf("ERROR: self-restart spawn failed (exe=%s): %v", exePath, err)
				return gateway.RestartSpawnResult{}, err
			}
			log.Printf("Self-restart spawned successor process (exe=%s, child_pid=%d, breakaway=%t)", exePath, res.PID, res.Breakaway)
			return gateway.RestartSpawnResult{
				PID:       res.PID,
				Breakaway: res.Breakaway,
				Cancel:    res.Cancel,
			}, nil
		},
		Shutdown: func() {
			log.Printf("Self-restart initiating graceful shutdown (pid=%d)", os.Getpid())
			requestExit()
		},
	})

	go func() {
		if err := gwSrv.Serve(); err != nil {
			log.Printf("Gateway HTTP server stopped with error: %v", err)
		}
	}()
	if cfg.ApprovalAttestedListener.Enabled {
		log.Printf("Attested approval listener on https://127.0.0.1:%d", cfg.ApprovalAttestedListener.Port)
		go func() {
			if err := gwSrv.ServeAttested(); err != nil {
				log.Printf("Attested approval listener stopped with error: %v", err)
			}
		}()
	}
	go func() {
		if err := admSrv.Serve(); err != nil {
			log.Printf("Admin HTTP server stopped with error: %v", err)
		}
	}()

	mgr.SetReady(true)
	log.Printf("%s %s listening on http://%s (admin UI on http://%s)", config.AppName, version, gwSrv.Addr(), admSrv.Addr())
	if waitPID > 0 {
		log.Printf("%s %s started via self-restart (parent_pid=%d, pid=%d)", config.AppName, version, waitPID, os.Getpid())
		auditLog.Record(audit.Event{
			Kind:    "lifecycle",
			Service: "system",
			Action:  "gateway_restarted",
			Detail:  fmt.Sprintf("version=%s parent_pid=%d pid=%d", version, waitPID, os.Getpid()),
		})
	}
	auditLog.Record(audit.Event{Kind: "lifecycle", Action: "gateway_started", Detail: version})

	if useConsole {
		fmt.Printf("%s %s listening on http://%s\n", config.AppName, version, gwSrv.Addr())
		if !term.IsTerminal(int(os.Stdout.Fd())) {
			fmt.Println("An interactive console is required for a Local Admin UI login link.")
		} else if link, err := admSrv.IssueLoginURL(); err != nil {
			fmt.Println("Could not generate a Local Admin UI login link.")
		} else {
			fmt.Printf("Local Admin UI (one-time login): %s\n", link)
		}
		if masterNotice != "" {
			fmt.Println(masterNotice)
		}
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		select {
		case <-sig:
		case <-stopCh:
		}
		shutdown()
		return
	}

	if masterNotice != "" {
		go func() {
			time.Sleep(500 * time.Millisecond)
			app.Notify(config.AppName, masterNotice)
		}()
	}
	if err := app.Run(); err != nil {
		shutdown()
		failGUI(false, fmt.Sprintf("トレイの起動に失敗しました:\n%v", err))
	}
}
