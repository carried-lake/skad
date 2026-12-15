//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fabian/skad/internal/ingest"
)

func TestIngestScanRechazaViejo(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-viejo")
	store := New(pool)

	if _, err := store.IngestScan(ctx, scanPayload("it-viejo", hora(6, 12),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("ingesta nueva: %v", err)
	}
	_, err := store.IngestScan(ctx, scanPayload("it-viejo", hora(6, 11),
		servicio("apache2", "apache", "http_server")))
	if !errors.Is(err, ingest.ErrStale) {
		t.Fatalf("err = %v, quiero ErrStale", err)
	}

	if total := contarItemsHost(t, pool, "it-viejo"); total != 1 {
		t.Fatalf("items = %d, quiero 1", total)
	}
	var label string
	if err := pool.QueryRow(ctx, `
		SELECT label FROM watchlist_items WHERE host = 'it-viejo' AND deleted_at IS NULL`).Scan(&label); err != nil {
		t.Fatalf("leer item: %v", err)
	}
	if label != "it-viejo/nginx" {
		t.Fatalf("label = %q, quiero conservar el escaneo nuevo", label)
	}
	if total := contarEscaneosHost(t, pool, "it-viejo"); total != 1 {
		t.Fatalf("escaneos = %d, quiero 1", total)
	}
}

func TestIngestScanIdempotente(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-idempotente")
	store := New(pool)

	payload := scanPayload("it-idempotente", hora(6, 12),
		servicio("nginx", "nginx", "nginx"))
	primero, err := store.IngestScan(ctx, payload)
	if err != nil {
		t.Fatalf("primera ingesta: %v", err)
	}
	segundo, err := store.IngestScan(ctx, payload)
	if err != nil {
		t.Fatalf("segunda ingesta: %v", err)
	}
	if segundo.Services != primero.Services || segundo.Mapped != primero.Mapped ||
		segundo.Replaced != primero.Replaced {
		t.Fatalf("resultados = %+v / %+v", primero, segundo)
	}
	if total := contarItemsHost(t, pool, "it-idempotente"); total != 1 {
		t.Fatalf("items = %d, quiero 1 sin duplicar", total)
	}
}

func TestIngestScanColisionManual(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-colision")
	store := New(pool)

	const etiqueta = "it-colision/nginx"
	pool.Exec(ctx, `DELETE FROM watchlist_items WHERE label = $1`, etiqueta)
	t.Cleanup(func() {
		pool.Exec(context.Background(), `DELETE FROM watchlist_items WHERE label = $1`, etiqueta)
	})
	if _, err := pool.Exec(ctx, `
		INSERT INTO watchlist_items (label, vendor, product, match_mode)
		VALUES ($1, 'nginx', 'nginx', 'exact')`, etiqueta); err != nil {
		t.Fatalf("insertar manual: %v", err)
	}

	_, err := store.IngestScan(ctx, scanPayload("it-colision", hora(6, 12),
		servicio("nginx", "nginx", "nginx")))
	if !errors.Is(err, ingest.ErrEtiquetaConflicto) || !strings.Contains(err.Error(), etiqueta) {
		t.Fatalf("err = %v, quiero ErrEtiquetaConflicto nombrando %s", err, etiqueta)
	}
	if total := contarItemsHost(t, pool, "it-colision"); total != 0 {
		t.Fatalf("items scan = %d, quiero 0", total)
	}
	if total := contarEscaneosHost(t, pool, "it-colision"); total != 0 {
		t.Fatalf("escaneos = %d, quiero 0 (rollback)", total)
	}
	var origin string
	if err := pool.QueryRow(ctx, `
		SELECT origin FROM watchlist_items WHERE label = $1`, etiqueta).Scan(&origin); err != nil {
		t.Fatalf("leer manual: %v", err)
	}
	if origin != "manual" {
		t.Fatalf("origin = %q, quiero conservar el manual", origin)
	}
}
