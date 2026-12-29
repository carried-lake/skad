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
	"time"

	"github.com/fabian/skad/internal/config"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/log"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/tui"
)

// tuiFlagValues agrupa los flags de la TUI, incluidos los compartidos.
type tuiFlagValues struct {
	demoFlags
	NoColor  *bool
	NoSurvey *bool
}

func tuiOptions(fs *flag.FlagSet) tuiFlagValues {
	return tuiFlagValues{
		demoFlags: demoOptions(fs),
		NoColor:   fs.Bool("no-color", false, "desactivar colores (también NO_COLOR=1)"),
		NoSurvey:  fs.Bool("no-survey", false, "omitir la encuesta de inicio"),
	}
}

func runTUI(args []string) int {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	flags := tuiOptions(fs)

	if err := fs.Parse(args); err != nil {
		return 2
	}

	level, err := resolveMinSeverity(*flags.MinSeverity)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	distro, err := resolveDistro(*flags.Distro, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	host, err := resolveScanHost(*flags.Host, os.Hostname)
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

	local, err := openStore(*flags.DBPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer local.Close()

	agentID, err := local.AgentID(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}

	metadata, err := newMetadataChain(local, *flags.Fixtures)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}

	states, err := local.TriageAll(ctx)
	if err != nil {
		slog.Warn("No se pudo leer el triage", "error", err)
		states = map[string]store.TriageEntry{}
	}
	model := tui.NewModel(ctx, tui.Options{
		Inventory: inventory.Options{
			MappingPath:     *flags.MappingPath,
			MappingExplicit: flagWasSet(fs, "mapping"),
			CatalogPath:     *flags.CatalogPath,
			Fixtures:        *flags.Fixtures,
			Distro:          distro,
			CatalogExplicit: flagWasSet(fs, "catalog"),
			Saver:           local,
			CacheStore:      local,
			Enricher:        newEnricher(local, *flags.Fixtures),
			News:            newNews(local, *flags.Fixtures),
			Metadata:        metadata,
			Exposure:        &exposure.Options{},
			MinSeverity:     level,
			Host:            host,
			AgentID:         agentID,
			SkadVersion:     version,
			ScannedAt:       time.Now().UTC(),
		},
		Hostname:    host,
		NoColor:     *flags.NoColor,
		NoSurvey:    *flags.NoSurvey,
		MinSeverity: level,
		Triage:      states,
		Watchlist:   local,
		Context:     newContextLoader(local, cfg.HNRPS, cfg.NVDAPIKey, *flags.Fixtures, ""),
	})
	defer model.Close()

	slog.Info("TUI preparada", "hostname", host, "fixtures", *flags.Fixtures)
	if err := tui.Run(model); err != nil {
		slog.Error("TUI terminó con error", "error", err)
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	slog.Info("TUI finalizada")
	return 0
}
