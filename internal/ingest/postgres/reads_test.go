//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/ingest"
	"github.com/fabian/api-noticias-y-cves/internal/watchlist"
)

func TestUltimosEscaneos(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-latest-a")
	prepararHost(t, pool, "it-latest-b")
	store := New(pool)

	if _, err := store.IngestScan(ctx, scanPayload("it-latest-a", hora(6, 12),
		servicio("nginx", "nginx", "nginx"),
		servicio("apache2", "apache", "http_server"))); err != nil {
		t.Fatalf("ingesta a 12: %v", err)
	}
	if _, err := store.IngestScan(ctx, scanPayload("it-latest-b", hora(6, 11),
		servicio("samba", "samba", "samba"))); err != nil {
		t.Fatalf("ingesta b: %v", err)
	}
	if _, err := store.IngestScan(ctx, scanPayload("it-latest-a", hora(6, 13),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("ingesta a 13: %v", err)
	}

	resumenes, err := store.UltimosEscaneos(ctx)
	if err != nil {
		t.Fatalf("UltimosEscaneos: %v", err)
	}
	porHost := make(map[string]ingest.ScanSummary)
	for _, resumen := range resumenes {
		porHost[resumen.Host] = resumen
	}
	a, ok := porHost["it-latest-a"]
	if !ok {
		t.Fatalf("falta it-latest-a en %+v", resumenes)
	}
	if !a.ScannedAt.Equal(hora(6, 13)) || a.Services != 1 || a.Mapped != 1 || a.Unmapped != 0 {
		t.Fatalf("resumen a = %+v", a)
	}
	b, ok := porHost["it-latest-b"]
	if !ok {
		t.Fatalf("falta it-latest-b en %+v", resumenes)
	}
	if !b.ScannedAt.Equal(hora(6, 11)) || b.Services != 1 {
		t.Fatalf("resumen b = %+v", b)
	}

	items, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	for _, item := range items {
		if item.Label == "it-latest-a/nginx" {
			if item.Origin != "scan" || item.Host != "it-latest-a" {
				t.Fatalf("item de escaneo = %+v", item)
			}
			return
		}
	}
	t.Fatalf("no se listó it-latest-a/nginx: %+v", items)
}

func TestFuentesHost(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-fuentes")
	store := New(pool)

	primero := scanPayload("it-fuentes", hora(6, 12), servicio("nginx", "nginx", "nginx"))
	primero.Sources = []ingest.Source{
		{Name: "trivy", UpdatedAt: hora(6, 10)},
		{Name: "kev", UpdatedAt: hora(6, 9)},
	}
	if _, err := store.IngestScan(ctx, primero); err != nil {
		t.Fatalf("primera ingesta: %v", err)
	}

	segundo := scanPayload("it-fuentes", hora(6, 13), servicio("nginx", "nginx", "nginx"))
	segundo.Sources = []ingest.Source{{Name: "epss", UpdatedAt: hora(6, 11)}}
	if _, err := store.IngestScan(ctx, segundo); err != nil {
		t.Fatalf("segunda ingesta: %v", err)
	}

	fuentes, err := store.FuentesHost(ctx, "it-fuentes")
	if err != nil {
		t.Fatalf("FuentesHost: %v", err)
	}
	if len(fuentes) != 1 || fuentes[0].Name != "epss" ||
		!fuentes[0].UpdatedAt.Equal(hora(6, 11)) {
		t.Fatalf("fuentes = %+v, quiero solo las del último escaneo", fuentes)
	}

	vacias, err := store.FuentesHost(ctx, "it-sin-escaneos")
	if err != nil {
		t.Fatalf("FuentesHost vacío: %v", err)
	}
	if len(vacias) != 0 {
		t.Fatalf("fuentes = %+v, quiero ninguna", vacias)
	}
}

func TestDeleteScanItemRechazado(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-baja")
	store := New(pool)

	if _, err := store.IngestScan(ctx, scanPayload("it-baja", time.Now().UTC(),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("IngestScan: %v", err)
	}

	var id string
	if err := pool.QueryRow(ctx, `
		SELECT id::text FROM watchlist_items WHERE host = 'it-baja'`).Scan(&id); err != nil {
		t.Fatalf("leer id: %v", err)
	}
	if err := store.Delete(ctx, id); !errors.Is(err, ingest.ErrScanItemReadOnly) {
		t.Fatalf("err = %v, quiero ErrScanItemReadOnly", err)
	}
	if total := contarItemsHost(t, pool, "it-baja"); total != 1 {
		t.Fatalf("items = %d, quiero conservar el ítem", total)
	}

	manual, err := store.Create(ctx, watchlist.ItemInput{
		Label: "it-baja manual", Vendor: "acme", Product: "widget",
	})
	if err != nil {
		t.Fatalf("Create manual: %v", err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `DELETE FROM watchlist_items WHERE id = $1::uuid`, manual.ID)
	})
	if err := store.Delete(ctx, manual.ID); err != nil {
		t.Fatalf("Delete manual: %v", err)
	}
}
