// Command artex runs the ARTEX backend: the dual PostgreSQL graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend. Fusion build: local 0.7 main (exec privilege drop,
// isolated home, secret scrub, drain shutdown) + Pro 0.4.12 additions
// (license notice, doctor, instance lock, self-update bootstrap, KB, stage).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/kb"
	"github.com/Autumn-27/artex/selfupdate"
	"github.com/Autumn-27/artex/server"
)

// configSnapshot is the single startup log line describing the effective
// configuration. It carries no credential material: the DSN is passed through
// config.Redact, and no key or token value is ever included.
type configSnapshot struct {
	Version           string   `json:"version"`
	ConfigFile        string   `json:"config_file"`
	ConfigFileFound   bool     `json:"config_file_found"`
	PGDSN             string   `json:"pg_dsn"`
	PGDSNSource       string   `json:"pg_dsn_source"`
	DataDir           string   `json:"data_dir"`
	SkillDir          string   `json:"skill_dir"`
	KeyDir            string   `json:"key_dir"`
	Addr              string   `json:"addr"`
	Proxy             string   `json:"proxy"`
	NoiseProfile      string   `json:"noise_profile"`
	UntrustedBoundary bool     `json:"untrusted_boundary"`
	TrustedProxies    []string `json:"trusted_proxies"`
}

// logConfigSnapshot emits one structured line so an operator can reproduce the
// exact configuration of a run from the logs. A serialization failure is
// reported but never aborts startup.
func logConfigSnapshot(s configSnapshot) {
	b, err := json.Marshal(s)
	if err != nil {
		log.Printf("[config] snapshot unavailable: %v", err)
		return
	}
	log.Printf("[config] snapshot %s", b)
}

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "0.4.12-fusion"

const banner = `
    _    ____ _____ _______  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI autonomous penetration testing system")
	fmt.Printf("  version %s  ·  %s/%s  ·  %s  ·  listening on %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main maps run's result onto the process exit code. The body lives in a
// function that can *return* rather than os.Exit, so its own defers still run.
func main() {
	// Started as the Bash shim or as an MCP drop command: drop the identity and exec
	// the real program. It returns only for an ordinary start.
	server.RunExecShimIfRequested(os.Args)
	// Before any listener or child exists: keep the secrets out of /proc/<pid>/environ.
	server.SealProcessEnv()
	os.Exit(run())
}

// flagWasSet reports whether the operator passed the named flag.
func flagWasSet(name string) bool {
	set := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

func run() int {
	// `artex doctor` deployment precheck: read-only, before any store or flag work.
	if len(os.Args) > 1 && os.Args[1] == "doctor" {
		return runDoctor(os.Args[2:])
	}

	var (
		addr    = flag.String("addr", "127.0.0.1:8787", "HTTP listen address")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "runtime data directory: traffic index, task files, transcripts (default: data/ next to the executable)")
		homeDir = flag.String("home", "", "isolated home of the process tree; keep it outside Desktop/Documents/Downloads so macOS asks for no permission (default: <data>/home)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		// Identity of every agent process (Bash, the shell, custom tools, MCP stdio).
		// A negative uid turns the drop off; 0 (root) is refused.
		execUID = flag.Int("exec-uid", server.DefaultExecUID, "uid that agent processes run as (Bash, shell, custom tools, MCP stdio); -1 turns the drop off")
		execGID = flag.Int("exec-gid", server.DefaultExecGID, "gid that agent processes run as")
	)
	flag.Parse()

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	// Single-instance guard: one process per data directory / database. A second
	// process would reset running intents to open on startup.
	release, already, lockErr := acquireInstanceLock(instanceKey(*dataDir))
	switch {
	case lockErr != nil:
		log.Printf("[instance] 单实例锁不可用，继续启动（无法防重复启动）: %v", lockErr)
	case already:
		log.Printf("[instance] ARTEX 已在运行（同一数据库/数据目录），本次启动退出")
		fmt.Println("ARTEX 已在运行，本次启动已退出。")
		return 0
	default:
		defer release()
	}

	// Keep the process tree out of macOS-protected folders (Documents, Desktop,
	// Downloads, Music) so TCC never prompts on the operator's machine. Must run
	// before anything spawns a child; darwin only, no-op elsewhere.
	if *homeDir == "" {
		*homeDir = filepath.Join(*dataDir, "home")
	}
	isolateHome(*homeDir)

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Resolve every effective setting before starting the stores, then emit a
	// single structured snapshot line.
	cfgPath := config.Path() // absolute, so `go run`'s relative CWD is unambiguous
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	_, statErr := os.Stat(cfgPath)
	cfgFound := statErr == nil

	skillDir, err := config.SkillDir()
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	if abs, e := filepath.Abs(skillDir); e == nil {
		skillDir = abs
	}
	log.Printf("[config] skill 目录: %s", skillDir)
	// JWT signing key directory (also holds secret.key, see server.NewManager).
	keyDir := config.KeyDir()
	// Proxies whose X-Forwarded-For the login rate limit reads; empty trusts none.
	trusted, err := server.ParseTrustedProxies(os.Getenv("ARTEX_TRUSTED_PROXIES"))
	if err != nil {
		log.Printf("[config] ARTEX_TRUSTED_PROXIES: %v", err)
		return 1
	}
	trustedAddrs := make([]string, 0, len(trusted))
	for _, p := range trusted {
		trustedAddrs = append(trustedAddrs, p.String())
	}

	dsn, dsnSource, dsnErr := config.PostgresDSN()
	if dsnErr != nil {
		dsn, dsnSource = "", "unavailable"
	}
	logConfigSnapshot(configSnapshot{
		Version:           version,
		ConfigFile:        cfgPath,
		ConfigFileFound:   cfgFound,
		PGDSN:             config.Redact(dsn),
		PGDSNSource:       dsnSource,
		DataDir:           *dataDir,
		SkillDir:          skillDir,
		KeyDir:            keyDir,
		Addr:              *addr,
		Proxy:             *proxy,
		NoiseProfile:      egress.ProfileFromEnv().Name,
		UntrustedBoundary: agent.UntrustedBoundaryEnabled(),
		TrustedProxies:    trustedAddrs,
	})

	// Agent processes run as the executor identity, never as the server's root (see
	// server/execpriv.go). An explicit option that cannot be applied stops the start.
	priv, err := server.ResolveExecPrivilege(*execUID, *execGID, flagWasSet("exec-uid") || flagWasSet("exec-gid"))
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	if err := server.PrepareExecPrivilege(&priv, *dataDir, config.KeyDir(), config.Path()); err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	if err := server.InstallBashShim(priv); err != nil {
		log.Printf("[config] %v", err)
		return 1
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	srv := server.New(ctx, mgr, skillDir, *dataDir, keyDir, server.WithSecretScrub(), server.WithTrustedProxies(trusted), server.WithExecPrivilege(priv))
	// Tighten sensitive file permissions: config.json holds the database password,
	// jwt.key signs login sessions.
	restrictSensitiveFile(config.Path())
	restrictSensitiveFile(filepath.Join(keyDir, "jwt.key"))
	restrictSensitiveFile(filepath.Join(keyDir, "secret.key"))
	srv.SetListenAddr(*addr)
	// Managed staging (F13) download URLs reuse the main listen address.
	srv.SetStageBaseURL(*addr)

	// Cross-target knowledge base (Pro redteam home: knowledge.db + pocs/).
	// Disabled when unresolved; a broken/missing database logs and stays off.
	if kbDir := config.KnowledgeDir(); kbDir != "" {
		kbClient, err := kb.Open(kbDir)
		if err != nil {
			log.Printf("[kb] 知识库不可用，已禁用: %v", err)
		} else if kbClient != nil {
			defer func() { _ = kbClient.Close() }()
			srv.SetKnowledge(kbClient)
		}
	} else {
		log.Printf("[kb] 未配置知识库（config.json knowledge_dir / ARTEX_KB_DIR），相关功能停用")
	}

	// ReadTimeout bounds how long the request headers and body may take to arrive.
	// It does not limit how long a handler runs, so an event stream stays open.
	// WriteTimeout is left unset: a write deadline would cut that stream.
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	go func() {
		log.Printf("ARTEX %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Loopback dual stack: the default binds IPv4 127.0.0.1 only, while browsers
	// often resolve http://localhost to ::1 first. For an IPv4-loopback listen
	// address add an [::1] listener on the same port sharing the same handler.
	if isIPv4LoopbackListen(*addr) {
		if ln6, err := net.Listen("tcp", "[::1]:"+portOfListen(*addr)); err != nil {
			log.Printf("[serve] IPv6 回环监听未启用(%v)：用 localhost 访问的浏览器请改用 127.0.0.1", err)
		} else {
			go func() {
				log.Printf("[serve] 回环双栈已启用：[::1]:%s 与 %s 共用同一入口（localhost 两种解析都通）",
					portOfListen(*addr), *addr)
				if err := httpSrv.Serve(ln6); err != nil && err != http.ErrServerClosed {
					log.Printf("[serve] IPv6 回环监听结束: %v", err)
				}
			}()
		}
	}

	// Two ways out: a signal (normal stop → exit 0) or a staged update request
	// (→ exit 75 so the supervisor relaunches and bootstrap installs the build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	// Close the listener before draining. Otherwise a request accepted during
	// the drain can start a detached run, and mgr.Close runs while that run
	// is still writing.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	httpErr := httpSrv.Shutdown(shutdownCtx)
	cancel()
	if httpErr != nil {
		log.Printf("http shutdown: %v", httpErr)
	}
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 15*time.Second)
	drainErr := srv.Wait(drainCtx)
	drainCancel()
	if drainErr != nil {
		log.Printf("task drain: %v", drainErr)
	}
	// The health writer flushes on ctx.Done(). Wait for it before the deferred
	// store close, so the last cooling window is not written at a closed database.
	srv.FlushLLMHealth()
	if code != 0 {
		return code
	}
	if httpErr != nil || drainErr != nil {
		return 1
	}
	return 0
}

// isIPv4LoopbackListen reports whether the listen address is IPv4 loopback only
// (127.0.0.1:8787 / 127.0.0.1 ...): only those get an extra IPv6 loopback listen.
func isIPv4LoopbackListen(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	return host == "127.0.0.1" || strings.HasPrefix(host, "127.")
}

// portOfListen returns the port of the listen address ("127.0.0.1:8787" → "8787").
func portOfListen(addr string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil {
		return p
	}
	if i := strings.LastIndexByte(addr, ':'); i >= 0 {
		return addr[i+1:]
	}
	return "8787"
}

// restrictSensitiveFile tightens file permissions to the current user (0600 on
// unix). Failures only log — startup must not depend on chmod.
func restrictSensitiveFile(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	if _, err := os.Stat(path); err != nil {
		return
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(path, 0o600)
	}
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
