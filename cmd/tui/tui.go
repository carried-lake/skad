package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/fabian/api-noticias-y-cves/internal/config"
	"github.com/fabian/api-noticias-y-cves/internal/exposure"
	"github.com/fabian/api-noticias-y-cves/internal/inventory"
	"github.com/fabian/api-noticias-y-cves/internal/log"
	"github.com/fabian/api-noticias-y-cves/internal/store"
	"github.com/fabian/api-noticias-y-cves/internal/tui"
)

func runTUI(args []string) int {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fixtures, mappingPath, catalogPath, dbPath, minSeverity := demoOptions(fs)
	noColor := fs.Bool("no-color", false, "desactivar colores (también NO_COLOR=1)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	level, err := resolveMinSeverity(*minSeverity)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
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

	local, err := openStore(*dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer local.Close()

	hostname, _ := os.Hostname()
	states, err := local.TriageAll(ctx)
	if err != nil {
		slog.Warn("No se pudo leer el triage", "error", err)
		states = map[string]store.TriageEntry{}
	}
	model := tui.NewModel(ctx, tui.Options{
		Inventory: inventory.Options{
			MappingPath: *mappingPath,
			CatalogPath: *catalogPath,
			Fixtures:    *fixtures,
			Saver:       local,
			Enricher:    newEnricher(local, *fixtures),
			News:        newNews(local, *fixtures),
			Exposure:    &exposure.Options{},
			MinSeverity: level,
		},
		Hostname:    hostname,
		NoColor:     *noColor,
		MinSeverity: level,
		Triage:      states,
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
