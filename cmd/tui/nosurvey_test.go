package main

import (
	"context"
	"flag"
	"path/filepath"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/tui"
)

func TestNoSurveyFlagYWiringWatchlist(t *testing.T) {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	flags := tuiOptions(fs)
	if err := fs.Parse([]string{"--no-survey"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !*flags.NoSurvey {
		t.Fatal("--no-survey no quedó activo")
	}

	empty := flag.NewFlagSet("tui", flag.ContinueOnError)
	defaults := tuiOptions(empty)
	if err := empty.Parse(nil); err != nil {
		t.Fatalf("parse vacío: %v", err)
	}
	if *defaults.NoSurvey {
		t.Fatal("sin flag la encuesta debe mostrarse")
	}

	local, err := openStore(filepath.Join(t.TempDir(), "scans.db"))
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer local.Close()

	var watchlist tui.WatchlistStore = local
	if _, err := watchlist.WatchlistAdd(context.Background(), "php", []string{"php8"}); err != nil {
		t.Fatalf("WatchlistAdd por la interfaz de la TUI: %v", err)
	}
}
