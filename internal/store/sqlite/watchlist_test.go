package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/fabian/skad/internal/store/sqlite"
	"github.com/fabian/skad/internal/watchlist"
)

func TestWatchlistNormalizaAliasesYAbre(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scans.db")
	ctx := context.Background()

	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	item, err := s.WatchlistAdd(ctx, "  Apache   HTTP   Server  ",
		[]string{"httpd", " Apache2 ", "httpd"})
	if err != nil {
		t.Fatalf("WatchlistAdd: %v", err)
	}
	if item.Label != "apache http server" {
		t.Fatalf("label = %q", item.Label)
	}
	if want := []string{"apache2", "httpd"}; !reflect.DeepEqual(item.Aliases, want) {
		t.Fatalf("aliases = %#v, quiero %#v", item.Aliases, want)
	}
	if item.ID == 0 {
		t.Fatal("el ítem no recibió id")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("reabrir: %v", err)
	}
	defer reopened.Close()

	items, err := reopened.WatchlistAll(ctx)
	if err != nil {
		t.Fatalf("WatchlistAll: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("ítems = %#v", items)
	}
	if items[0].Label != "apache http server" {
		t.Fatalf("label tras reabrir = %q", items[0].Label)
	}
	if want := []string{"apache2", "httpd"}; !reflect.DeepEqual(items[0].Aliases, want) {
		t.Fatalf("aliases tras reabrir = %#v, quiero %#v", items[0].Aliases, want)
	}
}

func TestWatchlistRechazaDuplicado(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.WatchlistAdd(ctx, "php", nil); err != nil {
		t.Fatalf("WatchlistAdd php: %v", err)
	}
	if _, err := s.WatchlistAdd(ctx, "  PHP  ", nil); !errors.Is(err, watchlist.ErrEtiquetaDuplicada) {
		t.Fatalf("error = %v, quiero ErrEtiquetaDuplicada", err)
	}
	items, err := s.WatchlistAll(ctx)
	if err != nil {
		t.Fatalf("WatchlistAll: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("ítems = %d, quiero 1", len(items))
	}
}

func TestWatchlistRechazaEtiquetaVacia(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.WatchlistAdd(ctx, "   ", []string{"x"}); !errors.Is(err, watchlist.ErrValidacion) {
		t.Fatalf("error = %v, quiero ErrValidacion", err)
	}
	items, err := s.WatchlistAll(ctx)
	if err != nil {
		t.Fatalf("WatchlistAll: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("ítems = %d, quiero 0", len(items))
	}
}

func TestWatchlistRechazaAliasDeOtraEtiqueta(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.WatchlistAdd(ctx, "apache http server", []string{"apache2"}); err != nil {
		t.Fatalf("WatchlistAdd apache: %v", err)
	}
	if _, err := s.WatchlistAdd(ctx, "php", []string{"apache2"}); !errors.Is(err, watchlist.ErrValidacion) {
		t.Fatalf("error = %v, quiero ErrValidacion", err)
	}
}

func TestWatchlistRechazaEtiquetaQueEsAliasActivo(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.WatchlistAdd(ctx, "apache http server", []string{"apache2"}); err != nil {
		t.Fatalf("WatchlistAdd apache: %v", err)
	}
	if _, err := s.WatchlistAdd(ctx, "apache2", nil); !errors.Is(err, watchlist.ErrValidacion) {
		t.Fatalf("error = %v, quiero ErrValidacion", err)
	}
	items, err := s.WatchlistAll(ctx)
	if err != nil {
		t.Fatalf("WatchlistAll: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("ítems = %d, quiero 1", len(items))
	}
}

func TestWatchlistBorra(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	item, err := s.WatchlistAdd(ctx, "php", []string{"php8"})
	if err != nil {
		t.Fatalf("WatchlistAdd: %v", err)
	}
	if err := s.WatchlistDelete(ctx, item.ID); err != nil {
		t.Fatalf("WatchlistDelete: %v", err)
	}
	items, err := s.WatchlistAll(ctx)
	if err != nil {
		t.Fatalf("WatchlistAll: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("ítems = %#v", items)
	}
	if err := s.WatchlistDelete(ctx, item.ID); !errors.Is(err, watchlist.ErrNoEncontrado) {
		t.Fatalf("error = %v, quiero ErrNoEncontrado", err)
	}
}
