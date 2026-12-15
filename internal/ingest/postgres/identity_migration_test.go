//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/fabian/skad/internal/ingest"
)

func TestIngestScanConflictoIdentidad(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-ident-a")
	prepararHost(t, pool, "it-ident-b")
	store := New(pool)

	const agenteA = "agent-ident-a"
	const agenteB = "agent-ident-b"
	primero := scanPayload("it-ident-a", hora(6, 12), servicio("nginx", "nginx", "nginx"))
	primero.AgentID = agenteA
	if _, err := store.IngestScan(ctx, primero); err != nil {
		t.Fatalf("ingesta inicial: %v", err)
	}

	mismoHostOtroAgente := scanPayload("it-ident-a", hora(6, 13),
		servicio("nginx", "nginx", "nginx"))
	mismoHostOtroAgente.AgentID = agenteB
	_, err := store.IngestScan(ctx, mismoHostOtroAgente)
	if !errors.Is(err, ingest.ErrAgenteConflicto) {
		t.Fatalf("conflicto mismo host err = %v, quiero ErrAgenteConflicto", err)
	}
	if total := contarEscaneosHost(t, pool, "it-ident-a"); total != 1 {
		t.Fatalf("escaneos = %d, quiero 1 sin escribir", total)
	}

	mismoAgenteOtroHost := scanPayload("it-ident-b", hora(6, 13),
		servicio("nginx", "nginx", "nginx"))
	mismoAgenteOtroHost.AgentID = agenteA
	_, err = store.IngestScan(ctx, mismoAgenteOtroHost)
	if !errors.Is(err, ingest.ErrAgenteConflicto) {
		t.Fatalf("conflicto agente en otro host err = %v", err)
	}
	if total := contarEscaneosHost(t, pool, "it-ident-b"); total != 0 {
		t.Fatalf("escaneos host b = %d, quiero 0", total)
	}

	mismaPareja := scanPayload("it-ident-a", hora(6, 14),
		servicio("nginx", "nginx", "nginx"))
	mismaPareja.AgentID = agenteA
	if _, err := store.IngestScan(ctx, mismaPareja); err != nil {
		t.Fatalf("misma pareja host/agent_id debía aceptarse: %v", err)
	}
}

func TestIngestScanSoftDeleteReemplazo(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-softdel")
	store := New(pool)

	const etiqueta = "it-softdel/nginx"
	pool.Exec(ctx, `DELETE FROM watchlist_items WHERE label = $1`, etiqueta)
	t.Cleanup(func() {
		pool.Exec(context.Background(), `DELETE FROM watchlist_items WHERE label = $1`, etiqueta)
	})
	if _, err := pool.Exec(ctx, `
		INSERT INTO watchlist_items
			(label, vendor, product, match_mode, origin, host, deleted_at)
		VALUES ($1, 'nginx', 'nginx', 'exact', 'manual', NULL, now())`, etiqueta); err != nil {
		t.Fatalf("insertar manual borrado: %v", err)
	}

	primero, err := store.IngestScan(ctx, scanPayload("it-softdel", hora(6, 12),
		servicio("nginx", "nginx", "nginx"),
		servicio("apache2", "apache", "http_server")))
	if err != nil {
		t.Fatalf("primer ingesta: %v", err)
	}
	if primero.Services != 2 || primero.Mapped != 2 {
		t.Fatalf("resultado = %+v", primero)
	}

	segundo, err := store.IngestScan(ctx, scanPayload("it-softdel", hora(6, 13),
		servicio("nginx", "nginx", "nginx")))
	if err != nil {
		t.Fatalf("segunda ingesta: %v", err)
	}
	if segundo.Replaced != 1 {
		t.Fatalf("reemplazadas = %d, quiero 1", segundo.Replaced)
	}
	if total := contarItemsHost(t, pool, "it-softdel"); total != 1 {
		t.Fatalf("activos = %d, quiero 1", total)
	}
	var borrado int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM watchlist_items
		WHERE origin = 'scan' AND host = 'it-softdel'
		  AND label = 'it-softdel/apache2' AND deleted_at IS NOT NULL`).
		Scan(&borrado); err != nil {
		t.Fatalf("contar borrado: %v", err)
	}
	if borrado != 1 {
		t.Fatalf("apache2 borrado = %d, quiero 1 fila con deleted_at", borrado)
	}

	if _, err := store.IngestScan(ctx, scanPayload("it-softdel", hora(6, 13),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("ingesta repetida: %v", err)
	}
	if total := contarItemsHost(t, pool, "it-softdel"); total != 1 {
		t.Fatalf("activos tras repetir = %d, quiero 1 sin duplicar", total)
	}
}
