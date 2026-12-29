package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fabian/skad/internal/alert"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/log"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/scanpush"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/watch"
	"github.com/joho/godotenv"
)

// watchOptions es la configuración ya resuelta de `tui watch`.
type watchOptions struct {
	Config          watch.Config
	Once            bool
	DBPath          string
	MappingPath     string
	MappingExplicit bool
	CatalogPath     string
	Fixtures        bool
	Distro          string
	CatalogExplicit bool
	MinSeverity     priority.Level
	LogPath         string
	Host            string
	Push            scanpush.Config
}

// runWatch implementa `tui watch`.
func runWatch(args []string) int {
	return watchCommand(args, os.Stdout, os.Stderr)
}

func watchCommand(args []string, out, errOut io.Writer) int {
	_ = godotenv.Load()
	opts, code := parseWatchOptions(args, os.Getenv, errOut)
	if code != 0 {
		return code
	}

	closeLog, err := log.InitFile("info", opts.LogPath)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	defer closeLog()

	local, err := openStore(opts.DBPath)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	defer local.Close()

	agentID, err := local.AgentID(context.Background())
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}

	host := opts.Host
	if host == "" {
		host, _ = os.Hostname()
	}
	deps := watch.Deps{
		Load: func(ctx context.Context) (*inventory.Bundle, error) {
			return inventory.Load(ctx, inventory.Options{
				MappingPath:     opts.MappingPath,
				MappingExplicit: opts.MappingExplicit,
				CatalogPath:     opts.CatalogPath,
				Fixtures:        opts.Fixtures,
				Distro:          opts.Distro,
				CatalogExplicit: opts.CatalogExplicit,
				Saver:           local,
				CacheStore:      local,
				Enricher:        newEnricher(local, opts.Fixtures),
				News:            newNews(local, opts.Fixtures),
				Exposure:        &exposure.Options{},
				MinSeverity:     opts.MinSeverity,
				Host:            host,
				AgentID:         agentID,
				SkadVersion:     version,
			})
		},
		Store:         local,
		Channels:      transports(opts.Config),
		Host:          host,
		MaxDeliveries: opts.Config.MaxDeliveries,
		SummaryHour:   opts.Config.SummaryHour,
	}
	if opts.Push.Enabled {
		deps.Push = newPushFunc(opts.Push)
	}

	run := func(ctx context.Context) (watch.Result, error) {
		return watch.RunCycle(ctx, deps)
	}
	signalCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	tickCtx, stopTicks := context.WithCancel(context.Background())
	defer stopTicks()
	runCtx, cancelRuns := context.WithCancel(context.Background())
	defer cancelRuns()

	ticker := time.NewTicker(opts.Config.Interval)
	defer ticker.Stop()

	failed := false
	onResult := func(result watch.Result, err error) {
		if err != nil {
			failed = true
		}
		logResult(result, err)
	}
	wg := runCycles(tickCtx, runCtx, opts.Once, ticker.C, run, onResult)
	if opts.Once {
		wg.Wait()
		if failed {
			return 1
		}
		return 0
	}

	<-signalCtx.Done()
	stopTicks()
	if !waitCycles(wg, opts.Config.ShutdownTimeout, cancelRuns) {
		slog.Warn("El ciclo no terminó a tiempo; cancelando",
			"timeout", opts.Config.ShutdownTimeout)
	}
	return 0
}

// parseWatchOptions une entorno y flags; los flags ganan. Devuelve código de
// salida distinto de cero cuando la configuración es inválida.
func parseWatchOptions(args []string, getenv func(string) string, errOut io.Writer) (watchOptions, int) {
	envCfg, err := watch.ConfigFromEnv(getenv)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return watchOptions{}, 1
	}

	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(errOut)
	once := fs.Bool("once", false, "ejecutar un solo ciclo y salir")
	interval := fs.Duration("interval", envCfg.Interval, "intervalo entre ciclos")
	summaryHour := fs.Int("summary-hour", envCfg.SummaryHour, "hora local del resumen diario (0-23)")
	shutdown := fs.Duration("shutdown-timeout", envCfg.ShutdownTimeout, "espera máxima del ciclo al apagar")
	maxDeliveries := fs.Int("max-deliveries", envCfg.MaxDeliveries, "entregas por ciclo")
	webhook := fs.String("webhook", envCfg.WebhookURL, "URL del webhook de Wazuh")
	webhookToken := fs.String("webhook-token", envCfg.WebhookToken, "token Bearer del webhook")
	syslogAddr := fs.String("syslog", envCfg.SyslogAddr, "syslog del SIEM (udp://host:puerto o tcp://host:puerto)")
	dbPath := fs.String("db", "", "archivo SQLite (por defecto en el directorio de datos)")
	logPath := fs.String("log", filepath.Join("logs", "watch.log"), "archivo de log de watch")
	fixtures := fs.Bool("fixtures", false, "usar el host y el catálogo JSON de demo/")
	mappingPath := fs.String("mapping", inventory.DefaultMappingPath, "ruta del mapping curado")
	catalogPath := fs.String("catalog", inventory.DefaultCatalogPath, "ruta del catálogo JSON")
	minSeverity := fs.String("min-severity", "", "severidad mínima: critica, alta, media, baja o todas")
	distro := fs.String("distro", "", "familia de distro: auto, debian o arch (DISTRO)")
	host := fs.String("host", "", "host del escaneo y del push (gana a SKAD_HOST)")

	if err := fs.Parse(args); err != nil {
		return watchOptions{}, 2
	}

	level, err := resolveMinSeverity(*minSeverity)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return watchOptions{}, 2
	}
	resolvedDistro, err := resolveDistro(*distro, getenv)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return watchOptions{}, 2
	}

	cfg := watch.Config{
		Interval:        *interval,
		SummaryHour:     *summaryHour,
		ShutdownTimeout: *shutdown,
		MaxDeliveries:   *maxDeliveries,
		WebhookURL:      strings.TrimSpace(*webhook),
		WebhookToken:    strings.TrimSpace(*webhookToken),
		SyslogAddr:      strings.TrimSpace(*syslogAddr),
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return watchOptions{}, 1
	}

	hostFlag := strings.TrimSpace(*host)
	effectiveGetenv := func(key string) string {
		if key == "SKAD_HOST" && hostFlag != "" {
			return hostFlag
		}
		return getenv(key)
	}
	pushCfg, err := scanpush.ConfigFromEnv(effectiveGetenv)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return watchOptions{}, 1
	}
	hostValue := strings.TrimSpace(pushCfg.Host)
	if hostValue != "" {
		validated, err := resolveScanHost(hostValue, func() (string, error) {
			return "", fmt.Errorf("host inválido")
		})
		if err != nil {
			fmt.Fprintln(errOut, "error:", err)
			return watchOptions{}, 1
		}
		hostValue = validated
	}

	return watchOptions{
		Config:          cfg,
		Once:            *once,
		DBPath:          *dbPath,
		MappingPath:     *mappingPath,
		MappingExplicit: flagWasSet(fs, "mapping"),
		CatalogPath:     *catalogPath,
		Fixtures:        *fixtures,
		Distro:          resolvedDistro,
		CatalogExplicit: flagWasSet(fs, "catalog"),
		MinSeverity:     level,
		LogPath:         *logPath,
		Host:            hostValue,
		Push:            pushCfg,
	}, 0
}

func newPushFunc(cfg scanpush.Config) func(context.Context, *inventory.Bundle, map[string]store.TriageEntry) error {
	client := scanpush.NewClient(cfg)
	return func(ctx context.Context, bundle *inventory.Bundle, states map[string]store.TriageEntry) error {
		_, err := client.Push(ctx, scanpush.BuildPayload(bundle.Output(), states))
		return err
	}
}

func logResult(result watch.Result, err error) {
	if err != nil {
		slog.Error("Ciclo de vigilancia falló", "error", err)
		return
	}
	if result.PushErr != nil {
		slog.Warn("Push del escaneo falló; el ciclo continúa", "error", result.PushErr)
	}
	slog.Info("Ciclo de vigilancia completado",
		"scan_id", result.ScanID, "alertas", result.Alerts,
		"encolados", result.Enqueued, "entregados", result.Delivered,
		"fallidos", result.Failed, "pendientes", result.Pending,
		"resumen", result.Summary, "silenciados", result.Skipped)
}

func transports(cfg watch.Config) []alert.Transport {
	channels := make([]alert.Transport, 0, 2)
	if cfg.WebhookURL != "" {
		channels = append(channels, alert.NewWebhook(cfg.WebhookURL, cfg.WebhookToken, nil))
	}
	if cfg.SyslogAddr != "" {
		if sender, err := alert.NewSyslog(cfg.SyslogAddr); err == nil {
			channels = append(channels, sender)
		}
	}
	return channels
}

type cycleFunc func(context.Context) (watch.Result, error)

// runCycles ejecuta el primer ciclo y sigue con los ticks hasta cancelar.
func runCycles(tickCtx, runCtx context.Context, once bool, tick <-chan time.Time,
	run cycleFunc, onResult func(watch.Result, error)) *sync.WaitGroup {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		execute := func() {
			result, err := run(runCtx)
			if onResult != nil {
				onResult(result, err)
			}
		}
		execute()
		if once {
			return
		}
		for {
			select {
			case <-tickCtx.Done():
				return
			case <-tick:
				if tickCtx.Err() != nil {
					return
				}
				execute()
			}
		}
	}()
	return &wg
}

// waitCycles espera el ciclo en curso; al vencer cancela runCtx.
func waitCycles(wg *sync.WaitGroup, timeout time.Duration, cancel context.CancelFunc) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	if timeout <= 0 {
		<-done
		return true
	}
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		if cancel != nil {
			cancel()
		}
		<-done
		return false
	}
}
