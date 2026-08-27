package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fabian/api-noticias-y-cves/config"
	"github.com/fabian/api-noticias-y-cves/hackernews"
	"github.com/fabian/api-noticias-y-cves/handlers"
	"github.com/fabian/api-noticias-y-cves/nvd"
	"github.com/fabian/api-noticias-y-cves/supabase"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	cfg, err := config.Load()
	if err != nil {
		slog.Error("Error cargando configuración", "error", err)
		os.Exit(1)
	}

	pool, err := supabase.NewPool(cfg.DatabaseURL)
	if err != nil {
		slog.Error("Error conectando a Supabase", "error", err)
		os.Exit(1)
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

	mux.HandleFunc("/api/noticias", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			noticiasHandler.Listar(w, r)
		case http.MethodPost:
			noticiasHandler.Crear(w, r)
		default:
			http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/api/cves", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			cvesHandler.Listar(w, r)
		case http.MethodPost:
			cvesHandler.Crear(w, r)
		default:
			http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/api/noticias/sync", func(w http.ResponseWriter, r *http.Request) {
		syncHandler.Sync(w, r)
	})

	mux.HandleFunc("/api/cves/sync", func(w http.ResponseWriter, r *http.Request) {
		cveSyncHandler.Sync(w, r)
	})

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	})

	addr := ":" + cfg.ServerPort
	server := &http.Server{Addr: addr, Handler: mux}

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
		os.Exit(1)
	}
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
