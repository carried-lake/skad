package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	// Embebe la base de zonas IANA para imágenes mínimas sin /usr/share/zoneinfo.
	_ "time/tzdata"

	"github.com/fabian/skad/internal/config"
	"github.com/fabian/skad/internal/cvesources"
	"github.com/fabian/skad/internal/cvesync"
	"github.com/fabian/skad/internal/hackernews"
	"github.com/fabian/skad/internal/handlers"
	ingestpostgres "github.com/fabian/skad/internal/ingest/postgres"
	"github.com/fabian/skad/internal/log"
	"github.com/fabian/skad/internal/nvd"
	"github.com/fabian/skad/internal/supabase"
)

func main() {
	args := os.Args[1:]
	command := "run"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command, args = args[0], args[1:]
	}

	switch command {
	case "run":
		os.Exit(runServer())
	case "backfill-cves":
		os.Exit(runBackfill(args))
	case "agent-token":
		os.Exit(runAgentToken(args))
	case "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "comando desconocido: %s\n\n", command)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `uso: server [run|backfill-cves|agent-token] [flags]

  run            API HTTP y sincronizadores (por defecto)
  backfill-cves  enriquece CVEs viejas con vendor/product/CVSS (--limit)
  agent-token    emite o revoca tokens de agente (issue --host | revoke --id)
`)
}

// runServer mantiene el comportamiento histórico: sin argumentos arranca la
// API y exige DATABASE_URL.
func runServer() int {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("Error cargando configuración", "error", err)
		return 1
	}

	closeLog, err := log.Init(cfg.LogLevel, cfg.LogDir)
	if err != nil {
		slog.Error("Error inicializando logger", "error", err)
		return 1
	}
	defer closeLog()

	pool, err := supabase.NewPool(cfg.DatabaseURL)
	if err != nil {
		slog.Error("Error conectando a Supabase", "error", err)
		return 1
	}
	defer pool.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Los schedulers dejan de disparar ticks con tickCtx, pero los syncs en
	// curso reciben runCtx para poder cancelarse solo si el drenaje agota el
	// timeout.
	tickCtx, stopTicks := context.WithCancel(context.Background())
	defer stopTicks()

	runCtx, cancelRuns := context.WithCancel(context.Background())
	defer cancelRuns()

	drainTimeout, err := parseDrainTimeout(cfg.ShutdownTimeout)
	if err != nil {
		slog.Error("Error en configuración de apagado", "error", err)
		return 1
	}

	metrics := handlers.NewMetrics()
	noticiasHandler := &handlers.NoticiasHandler{Pool: pool, HostStaleAfter: cfg.HostStaleAfter}
	cvesHandler := &handlers.CVEsHandler{Pool: pool}
	syncHandler := &handlers.SyncHandler{
		Pool:     pool,
		Client:   hackernews.NewClient(cfg.HNRPS),
		MaxItems: cfg.HNMaxItems,
		Workers:  cfg.HNWorkers,
	}
	cveSyncService := cvesync.New(cvesync.Config{
		Pool:          pool,
		Client:        nvd.NewClient(cfg.NVDAPIKey),
		Chain:         newCVESources(cfg),
		CNA:           cvesources.NewCVEOrg(cfg.CNABaseURL, cfg.CVESourceTimeout),
		SourceTimeout: cfg.CVESourceTimeout,
		Days:          cfg.CVESyncDays,
	})
	cveSyncHandler := &handlers.CVESyncHandler{Service: cveSyncService}
	scanStore := ingestpostgres.New(pool)
	scanHub := handlers.NewScanHub()
	scansHandler := &handlers.ScansHandler{Store: scanStore, OnScan: scanHub.Publish}

	mux := http.NewServeMux()

	mux.HandleFunc("/api/noticias", handlers.RequireAuth(cfg.APIKey, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			noticiasHandler.Listar(w, r)
		case http.MethodPost:
			noticiasHandler.Crear(w, r)
		default:
			http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		}
	}))

	mux.HandleFunc("/api/cves", handlers.RequireAuth(cfg.APIKey, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			cvesHandler.Listar(w, r)
		case http.MethodPost:
			cvesHandler.Crear(w, r)
		default:
			http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		}
	}))

	mux.HandleFunc("/api/noticias/sync", handlers.RequireAuth(cfg.APIKey, func(w http.ResponseWriter, r *http.Request) {
		syncHandler.Sync(w, r)
	}))

	mux.HandleFunc("/api/cves/sync", handlers.RequireAuth(cfg.APIKey, func(w http.ResponseWriter, r *http.Request) {
		cveSyncHandler.Sync(w, r)
	}))

	registrarScans(mux, cfg.APIKey, scanStore, instrumentarIngesta(metrics, scansHandler.Ingest))

	mux.Handle("/health", &handlers.HealthHandler{Pool: pool, OnPing: metrics.ObserveHealth})
	mux.Handle("/metrics", handlers.NewMetricsHandler(metrics, cfg.APIKey))

	var panel *handlers.PanelHandler
	var panelAuth *handlers.PanelAuth
	if cfg.PanelEnabled {
		panel = nuevoPanelHandler(scanStore, cveSyncService, cfg)
		panelAuth = handlers.NewPanelAuth(cfg.APIKey, cfg.PanelCookieSecure)
	}
	live := &handlers.LiveHandler{Hub: scanHub}
	registrarPanel(mux, cfg.PanelEnabled, panel, panelAuth, live)

	addr := cfg.ServerBind + ":" + cfg.ServerPort
	server := newHTTPServer(addr, logRequests(conMetricas(mux, metrics)))

	var schedulers schedulerGroup
	schedulers.start(tickCtx, runCtx, "Hacker News", cfg.SyncInterval, func(c context.Context) (int, error) {
		res, err := syncHandler.Run(c)
		if err != nil {
			return 0, err
		}
		slog.Info("Sincronización de noticias completada",
			"sincronizadas", res.Sincronizadas,
			"fallidas", res.Fallidas,
			"categorias", res.Categorias)
		if len(res.Errores) > 0 {
			slog.Warn("Errores en sincronización de noticias", "errores", res.Errores)
		}
		return res.Sincronizadas, nil
	})
	schedulers.start(tickCtx, runCtx, "CVEs (NVD)", cfg.CVESyncInterval, cveSyncService.Run)

	slog.Info("Servidor iniciado", "addr", addr)

	shutdownDone := make(chan struct{})
	var shutdownDeadline time.Time
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		slog.Info("Apagando servidor...")

		// No se disparan más syncs programados; los que ya están en curso
		// siguen con runCtx.
		stopTicks()

		shutdownDeadline = time.Now().Add(drainTimeout)
		shutdownCtx, cancel := context.WithDeadline(context.Background(), shutdownDeadline)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			slog.Error("Error en shutdown HTTP", "error", err)
			// Fuerza el cierre de conexiones y handlers que sigan colgados.
			_ = server.Close()
		}
	}()

	codigo := 0
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("Error iniciando servidor", "error", err)
		codigo = 1
	}

	// Si el servidor falló sin señal, forzamos el apagado ordenado.
	stop()
	<-shutdownDone

	// El presupuesto de drenaje es uno solo: lo que haya consumido el
	// shutdown HTTP se descuenta de la espera de los schedulers.
	drenado := false
	if restante := time.Until(shutdownDeadline); restante > 0 {
		drenado = schedulers.wait(restante)
	}

	if drenado {
		slog.Info("Schedulers drenados")
	} else {
		slog.Warn("Timeout drenando schedulers; cancelando syncs en curso", "timeout", drainTimeout)
		cancelRuns()
		if !schedulers.wait(2 * time.Second) {
			slog.Error("Schedulers no terminaron tras cancelar el contexto")
		}
	}

	return codigo
}

func nuevoPanelHandler(store handlers.PanelStore, syncer handlers.PanelSyncer, cfg *config.Config) *handlers.PanelHandler {
	panel := handlers.NewPanelHandler(store, syncer, cfg.Timezone, cfg.PanelSince, cfg.HostStaleAfter)
	panel.MostrarDetalleTecnico = config.BindEsLoopback(cfg.ServerBind)
	return panel
}

// registrarScans monta la ingesta con API_KEY admin o tokens de agente.
func registrarScans(mux *http.ServeMux, apiKey string, tokens handlers.ScanTokenLookup,
	handler http.HandlerFunc) {
	mux.HandleFunc("POST /api/scans", handlers.RequireScanAuth(apiKey, tokens, handler))
}

// registrarPanel monta las rutas del panel solo cuando está activo. Apagado,
// cualquier ruta no-API cae en la página de panel desactivado con 404. Activo,
// todo salvo /login y el CSS pasa por la sesión y el CSRF de PanelAuth.
func registrarPanel(mux *http.ServeMux, enabled bool, panel *handlers.PanelHandler, auth *handlers.PanelAuth, live *handlers.LiveHandler) {
	if !enabled || panel == nil || auth == nil {
		mux.HandleFunc("/", handlers.PanelDesactivado)
		return
	}
	mux.HandleFunc("GET /login", auth.Login)
	mux.HandleFunc("POST /login", auth.Login)
	if live != nil {
		mux.HandleFunc("GET /panel/events", auth.ProtectStream(live.Events))
	}
	mux.HandleFunc("POST /logout", auth.Protect(auth.Logout))
	mux.HandleFunc("GET /{$}", auth.Protect(panel.Home))
	mux.HandleFunc("GET /watchlist", auth.Protect(panel.RedirigirWatchlist))
	mux.HandleFunc("POST /watchlist", auth.Protect(panel.CrearWatchlist))
	mux.HandleFunc("GET /watchlist/{id}/delete", auth.Protect(panel.ConfirmarBaja))
	mux.HandleFunc("POST /watchlist/{id}/delete", auth.Protect(panel.BorrarWatchlist))
	mux.HandleFunc("GET /cves/{cve_id}", auth.Protect(panel.Detalle))
	mux.HandleFunc("GET /maquinas", auth.Protect(panel.Maquinas))
	mux.HandleFunc("GET /maquinas/{host}", auth.Protect(panel.Maquina))
	mux.HandleFunc("POST /panel/sync", auth.Protect(panel.Sync))
	mux.HandleFunc("GET /panel/sync", auth.Protect(panel.SyncStatus))
	mux.HandleFunc("GET /static/panel.css", auth.Headers(panel.CSS))
	mux.HandleFunc("GET /static/panel-live.js", auth.Headers(panel.LiveScript))
	mux.HandleFunc("GET /static/mascota.css", auth.Headers(panel.MascotaCSS))
	mux.HandleFunc("GET /static/ping/{archivo}", auth.Headers(panel.PingAsset))
	mux.HandleFunc("/", auth.Protect(panel.NoEncontrado))
}

// parseDrainTimeout valida SHUTDOWN_TIMEOUT. Un valor vacío usa el default;
// un valor inválido o no positivo impide arrancar, porque un timeout de
// drenaje mal configurado dejaría el apagado sin cota.
func parseDrainTimeout(raw string) (time.Duration, error) {
	const defaultDrainTimeout = 10 * time.Second

	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultDrainTimeout, nil
	}

	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("SHUTDOWN_TIMEOUT inválido (%q): %w", raw, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("SHUTDOWN_TIMEOUT debe ser positivo, recibido %q", raw)
	}
	return d, nil
}

// newCVESources arma la cadena de fuentes con la configuración validada. Un
// error de construcción deja la cadena en nil: el sync sigue con NVD directo.
func newCVESources(cfg *config.Config) *cvesources.Chain {
	chain, err := cvesources.Build(cvesources.Config{
		CIRCLBaseURL: cfg.CIRCLBaseURL,
		EUVDBaseURL:  cfg.EUVDBaseURL,
		Timeout:      cfg.CVESourceTimeout,
		TTL:          cfg.CVESourceCacheTTL,
		Order:        cfg.CVESourceOrder,
		NVDAPIKey:    cfg.NVDAPIKey,
	})
	if err != nil {
		slog.Error("No se pudo construir la cadena de fuentes de CVE", "error", err)
		return nil
	}
	return chain
}

// runBackfill enriquece CVEs guardadas antes de que existiera vendor/product.
// Es un comando manual: no se ejecuta al arrancar ni compite con el scheduler.
func runBackfill(args []string) int {
	fs := flag.NewFlagSet("backfill-cves", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	limit := fs.Int("limit", 100, "máximo de CVEs a enriquecer en esta corrida")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}

	closeLog, err := log.Init(cfg.LogLevel, cfg.LogDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer closeLog()

	pool, err := supabase.NewPool(cfg.DatabaseURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer pool.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	service := cvesync.New(cvesync.Config{
		Pool:          pool,
		Client:        nvd.NewClient(cfg.NVDAPIKey),
		Chain:         newCVESources(cfg),
		CNA:           cvesources.NewCVEOrg(cfg.CNABaseURL, cfg.CVESourceTimeout),
		SourceTimeout: cfg.CVESourceTimeout,
		Days:          cfg.CVESyncDays,
	})
	enriquecidas, err := service.Backfill(ctx, *limit)

	fmt.Printf("CVEs enriquecidas: %d\n", enriquecidas)
	if err != nil {
		slog.Error("backfill de CVEs", "error", err)
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}
