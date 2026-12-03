package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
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
	case "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "comando desconocido: %s\n\n", command)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `uso: api-noticias-y-cves [run|inventory|tui] [flags]

  run        API HTTP y sincronizadores (por defecto)
  inventory  inventario local de servicios y CVEs (--json, --fixtures)
  tui        interfaz de terminal (--fixtures)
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

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	})

	addr := cfg.ServerBind + ":" + cfg.ServerPort
	server := &http.Server{Addr: addr, Handler: logRequests(mux)}

	go startScheduler(ctx, "Hacker News", cfg.SyncInterval, func(c context.Context) (int, error) {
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
	go startScheduler(ctx, "CVEs (NVD)", cfg.CVESyncInterval, cveSyncHandler.Run)

	slog.Info("Servidor iniciado", "addr", addr)

	go func() {
		<-ctx.Done()
		slog.Info("Apagando servidor...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			slog.Error("Error en shutdown", "error", err)
		}
	}()

	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("Error iniciando servidor", "error", err)
		return 1
	}
	return 0
}

// demoOptions comparte los flags de inventario y TUI.
func demoOptions(fs *flag.FlagSet) (*bool, *string, *string) {
	fixtures := fs.Bool("fixtures", false, "usar el catálogo JSON de demo/catalog.json")
	mappingPath := fs.String("mapping", inventory.DefaultMappingPath, "ruta del mapping curado")
	catalogPath := fs.String("catalog", inventory.DefaultCatalogPath, "ruta del catálogo JSON")
	return fixtures, mappingPath, catalogPath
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

	bundle, err := inventory.Load(ctx, inventory.Options{
		MappingPath: *mappingPath,
		CatalogPath: *catalogPath,
		DatabaseURL: cfg.DatabaseURL,
		Fixtures:    *fixtures,
	})
	if err != nil {
		slog.Error("Error cargando inventario", "error", err)
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer bundle.Close()

	for _, warning := range bundle.Warnings {
		slog.Warn("Aviso de inventario", "aviso", warning)
	}

	// La TUI interactiva llega en D4. Por ahora el comando valida el arranque
	// (sin exigir DATABASE_URL) y deja los logs en logs/tui.log.
	slog.Info("TUI preparada",
		"servicios", bundle.Inventory.Totals.Services,
		"todas", bundle.Inventory.Totals.All,
		"origen_catalogo", bundle.Source)
	fmt.Fprintln(os.Stderr, "TUI pendiente (D4); usa `go run . inventory` para ver el inventario.")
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

func startScheduler(ctx context.Context, name, interval string, run func(context.Context) (int, error)) {
	if interval == "" {
		return
	}

	d, err := time.ParseDuration(interval)
	if err != nil {
		slog.Error("Intervalo inválido", "scheduler", name, "intervalo", interval, "error", err)
		return
	}

	ticker := time.NewTicker(d)
	defer ticker.Stop()

	slog.Info("Sincronización programada", "scheduler", name, "intervalo", d)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			n, err := run(ctx)
			if err != nil {
				slog.Error("Error sincronizando", "scheduler", name, "error", err)
				continue
			}
			slog.Info("Sincronización completada", "scheduler", name, "registros", n)
		}
	}
}
