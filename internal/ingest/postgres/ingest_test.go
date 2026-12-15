//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"
)

func hora(dia, h int) time.Time {
	return time.Date(2026, 12, dia, h, 0, 0, 0, time.UTC)
}

func TestIngestScanReemplaza(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-reemplaza")
	store := New(pool)

	primero, err := store.IngestScan(ctx, scanPayload("it-reemplaza", hora(6, 12),
		servicio("nginx", "nginx", "nginx"),
		servicio("apache2", "apache", "http_server")))
	if err != nil {
		t.Fatalf("primer IngestScan: %v", err)
	}
	if primero.Services != 2 || primero.Mapped != 2 || primero.Unmapped != 0 ||
		primero.Replaced != 2 {
		t.Fatalf("resultado = %+v", primero)
	}
	if total := contarItemsHost(t, pool, "it-reemplaza"); total != 2 {
		t.Fatalf("items = %d, quiero 2", total)
	}

	segundo, err := store.IngestScan(ctx, scanPayload("it-reemplaza", hora(6, 13),
		servicio("nginx", "nginx", "nginx")))
	if err != nil {
		t.Fatalf("segundo IngestScan: %v", err)
	}
	if segundo.Replaced != 1 {
		t.Fatalf("reemplazadas = %d, quiero 1", segundo.Replaced)
	}
	if total := contarItemsHost(t, pool, "it-reemplaza"); total != 1 {
		t.Fatalf("items tras reemplazo = %d, quiero 1", total)
	}

	var label, vendor, product string
	if err := pool.QueryRow(ctx, `
		SELECT label, vendor, product FROM watchlist_items
		WHERE origin = 'scan' AND host = 'it-reemplaza' AND deleted_at IS NULL`).
		Scan(&label, &vendor, &product); err != nil {
		t.Fatalf("leer item: %v", err)
	}
	if label != "it-reemplaza/nginx" || vendor != "nginx" || product != "nginx" {
		t.Fatalf("item = %q/%q/%q", label, vendor, product)
	}
	if total := contarEscaneosHost(t, pool, "it-reemplaza"); total != 2 {
		t.Fatalf("escaneos = %d, quiero 2 en el historial", total)
	}
}

func TestIngestScanConservaOtrosHosts(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-host-a")
	prepararHost(t, pool, "it-host-b")
	store := New(pool)

	if _, err := store.IngestScan(ctx, scanPayload("it-host-a", hora(6, 12),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("ingesta host a: %v", err)
	}
	if _, err := store.IngestScan(ctx, scanPayload("it-host-b", hora(6, 12),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("ingesta host b: %v", err)
	}
	if _, err := store.IngestScan(ctx, scanPayload("it-host-a", hora(6, 13),
		servicio("apache2", "apache", "http_server"))); err != nil {
		t.Fatalf("reingesta host a: %v", err)
	}

	if total := contarItemsHost(t, pool, "it-host-a"); total != 1 {
		t.Fatalf("items host a = %d, quiero 1", total)
	}
	if total := contarItemsHost(t, pool, "it-host-b"); total != 1 {
		t.Fatalf("items host b = %d, quiero 1", total)
	}

	var label string
	if err := pool.QueryRow(ctx, `
		SELECT label FROM watchlist_items WHERE host = 'it-host-b'`).Scan(&label); err != nil {
		t.Fatalf("leer host b: %v", err)
	}
	if label != "it-host-b/nginx" {
		t.Fatalf("label host b = %q", label)
	}
}

func TestIngestScanRollback(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-rollback")
	prepararHost(t, pool, "it-rollback-viejo")
	store := New(pool)

	if _, err := store.IngestScan(ctx, scanPayload("it-rollback", hora(6, 12),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("ingesta inicial: %v", err)
	}
	// Deja la etiqueta ocupada por otro host para forzar el fallo del insert.
	if _, err := pool.Exec(ctx, `
		UPDATE watchlist_items SET host = 'it-rollback-viejo'
		WHERE host = 'it-rollback'`); err != nil {
		t.Fatalf("mover item: %v", err)
	}
	escaneosAntes := contarEscaneosHost(t, pool, "it-rollback")

	if _, err := store.IngestScan(ctx, scanPayload("it-rollback", hora(6, 13),
		servicio("nginx", "nginx", "nginx"))); err == nil {
		t.Fatal("la ingesta debía fallar por la etiqueta ocupada")
	}

	if total := contarEscaneosHost(t, pool, "it-rollback"); total != escaneosAntes {
		t.Fatalf("escaneos = %d, quiero %d (rollback)", total, escaneosAntes)
	}
	if total := contarItemsHost(t, pool, "it-rollback-viejo"); total != 1 {
		t.Fatalf("item previo = %d, quiero 1 (rollback)", total)
	}
}
