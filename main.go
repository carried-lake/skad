package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/fabian/api-noticias-y-cves/config"
	"github.com/fabian/api-noticias-y-cves/discovery"
	"github.com/fabian/api-noticias-y-cves/hackernews"
	"github.com/fabian/api-noticias-y-cves/handlers"
	"github.com/fabian/api-noticias-y-cves/inventory"
	"github.com/fabian/api-noticias-y-cves/lib/log"
	"github.com/fabian/api-noticias-y-cves/nvd"
	"github.com/fabian/api-noticias-y-cves/supabase"
	"github.com/fabian/api-noticias-y-cves/tui"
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
	case "inventory":
		os.Exit(runInventory(args))
	case "tui":
		os.Exit(runTUI(args))
	case "backfill-cves":
		os.Exit(runBackfill(args))
	case "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "comando desconocido: %s\n\n", command)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `uso: api-noticias-y-cves [run|inventory|tui|backfill-cves] [flags]

  run            API HTTP y sincronizadores (por defecto)
  inventory      inventario local de servicios y CVEs (--json, --fixtures)
  tui            interfaz de terminal (--fixtures, --no-color)
  backfill-cves  enriquece CVEs viejas con vendor/product/CVSS (--limit)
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

	noticiasHandler := &handlers.NoticiasHandler{Pool: pool}
	cvesHandler := &handlers.CVEsHandler{Pool: pool}
	syncHandler := &handlers.SyncHandler{
		Pool:     pool,
		Client:   hackernews.NewClient(cfg.HNRPS),
		MaxItems: cfg.HNMaxItems,
		Workers:  cfg.HNWorkers,
	}
	cveSyncHandler := &handlers.CVESyncHandler{
		Pool:   pool,
		Client: nvd.NewClient(cfg.NVDAPIKey),
		Days:   cfg.CVESyncDays,
	}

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

	mux.Handle("/health", &handlers.HealthHandler{Pool: pool})

	addr := cfg.ServerBind + ":" + cfg.ServerPort
	server := newHTTPServer(addr, logRequests(mux))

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
	schedulers.start(tickCtx, runCtx, "CVEs (NVD)", cfg.CVESyncInterval, cveSyncHandler.Run)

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

const (
	serverReadHeaderTimeout = 5 * time.Second
	serverReadTimeout       = 30 * time.Second
	// Los syncs manuales corren dentro del handler (NVD puede paginar y
	// respetar rate limits); el timeout debe dejarlos terminar.
	serverWriteTimeout = 5 * time.Minute
	serverIdleTimeout  = 60 * time.Second
)

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: serverReadHeaderTimeout,
		ReadTimeout:       serverReadTimeout,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       serverIdleTimeout,
	}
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

// demoOptions comparte los flags de inventario y TUI.
func demoOptions(fs *flag.FlagSet) (*bool, *string, *string) {
	fixtures := fs.Bool("fixtures", false, "usar el catálogo JSON de demo/catalog.json")
	mappingPath := fs.String("mapping", inventory.DefaultMappingPath, "ruta del mapping curado")
	catalogPath := fs.String("catalog", inventory.DefaultCatalogPath, "ruta del catálogo JSON")
	return fixtures, mappingPath, catalogPath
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

	handler := &handlers.CVESyncHandler{
		Pool:   pool,
		Client: nvd.NewClient(cfg.NVDAPIKey),
		Days:   cfg.CVESyncDays,
	}
	enriquecidas, err := handler.Backfill(ctx, *limit)

	fmt.Printf("CVEs enriquecidas: %d\n", enriquecidas)
	if err != nil {
		slog.Error("backfill de CVEs", "error", err)
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

func runInventory(args []string) int {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "emitir el inventario como JSON")
	fixtures, mappingPath, catalogPath := demoOptions(fs)

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.LoadOptional()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	bundle, err := inventory.Load(ctx, inventory.Options{
		MappingPath: *mappingPath,
		CatalogPath: *catalogPath,
		DatabaseURL: cfg.DatabaseURL,
		Fixtures:    *fixtures,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer bundle.Close()

	for _, warning := range bundle.Warnings {
		fmt.Fprintln(os.Stderr, "aviso:", warning)
	}

	if *jsonOut {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(bundle.Inventory); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		return 0
	}

	printInventory(os.Stdout, bundle)
	return 0
}

func printInventory(w io.Writer, bundle *inventory.Bundle) {
	inv := bundle.Inventory

	snapshot := inv.Snapshot
	if snapshot == "" {
		snapshot = "—"
	}
	if bundle.Source != "" {
		snapshot = fmt.Sprintf("%s (%s)", snapshot, bundle.Source)
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "SNAPSHOT\t%s\n", snapshot)
	fmt.Fprintln(tw, "SERVICIO\tTIPO\tVERSIÓN\tPRODUCTO\tPUERTOS\tAFECTAN/REVISADAS")
	for _, service := range inv.Services {
		counts := "—"
		if service.Catalog {
			counts = fmt.Sprintf("%d/%d", service.CVEs, service.Reviewed)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			service.Name,
			service.Kind,
			orDash(discovery.ShortVersion(service.Version)),
			orDash(service.Product),
			formatPorts(service.Ports),
			counts,
		)
	}
	tw.Flush()

	fmt.Fprintf(w, "\nservicios=%d todas=%d mapeadas=%d revisadas=%d afectan=%d\n",
		inv.Totals.Services,
		inv.Totals.All,
		inv.Totals.Mapped,
		inv.Totals.Reviewed,
		inv.Totals.Affecting,
	)
}

func runTUI(args []string) int {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fixtures, mappingPath, catalogPath := demoOptions(fs)
	noColor := fs.Bool("no-color", false, "desactivar colores (también NO_COLOR=1)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.LoadOptional()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}

	closeLog, err := log.InitFile(cfg.LogLevel, filepath.Join(cfg.LogDir, "tui.log"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer closeLog()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hostname, _ := os.Hostname()
	model := tui.NewModel(ctx, tui.Options{
		Inventory: inventory.Options{
			MappingPath: *mappingPath,
			CatalogPath: *catalogPath,
			DatabaseURL: cfg.DatabaseURL,
			Fixtures:    *fixtures,
		},
		Hostname: hostname,
		NoColor:  *noColor,
	})
	defer model.Close()

	slog.Info("TUI preparada", "hostname", hostname, "fixtures", *fixtures)
	if err := tui.Run(model); err != nil {
		slog.Error("TUI terminó con error", "error", err)
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	slog.Info("TUI finalizada")
	return 0
}

func orDash(value string) string {
	if value == "" {
		return "—"
	}
	return value
}

func formatPorts(ports []int) string {
	if len(ports) == 0 {
		return "—"
	}
	parts := make([]string, 0, len(ports))
	for _, port := range ports {
		parts = append(parts, fmt.Sprintf("%d", port))
	}
	return strings.Join(parts, ",")
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		slog.Info("petición",
			"método", r.Method,
			"ruta", r.URL.Path,
			"status", rec.status,
			"duracion", time.Since(start))
	})
}

// schedulerGroup agrupa los schedulers para poder drenarlos antes de cerrar
// el pool. start no bloquea: lanza una goroutine por scheduler.
type schedulerGroup struct {
	wg sync.WaitGroup
}

// start lanza un scheduler que deja de disparar nuevos syncs cuando tickCtx se
// cancela. Los syncs en curso reciben runCtx, que solo se cancela si el
// drenaje agota su timeout.
func (g *schedulerGroup) start(tickCtx, runCtx context.Context, name, interval string, run func(context.Context) (int, error)) {
	if interval == "" {
		return
	}

	d, err := time.ParseDuration(interval)
	if err != nil {
		slog.Error("Intervalo inválido", "scheduler", name, "intervalo", interval, "error", err)
		return
	}

	g.wg.Add(1)
	go func() {
		defer g.wg.Done()

		ticker := time.NewTicker(d)
		defer ticker.Stop()

		slog.Info("Sincronización programada", "scheduler", name, "intervalo", d)
		for {
			select {
			case <-tickCtx.Done():
				return
			case <-ticker.C:
				// Evita disparar un sync si el tick y la cancelación
				// llegaron a la vez durante el drenaje.
				if tickCtx.Err() != nil {
					return
				}
				n, err := run(runCtx)
				if err != nil {
					if errors.Is(err, handlers.ErrSyncEnCurso) {
						slog.Info("Sincronización omitida: ya hay una en curso", "scheduler", name)
						continue
					}
					slog.Error("Error sincronizando", "scheduler", name, "error", err)
					continue
				}
				slog.Info("Sincronización completada", "scheduler", name, "registros", n)
			}
		}
	}()
}

// wait espera a que terminen los schedulers lanzados. Devuelve false si
// timeout vence antes; con timeout <= 0 espera indefinidamente.
func (g *schedulerGroup) wait(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		g.wg.Wait()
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
		return false
	}
}
