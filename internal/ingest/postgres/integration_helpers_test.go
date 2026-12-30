//go:build integration

package postgres

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func integrationPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		if os.Getenv("REQUIRE_INTEGRATION") == "1" {
			t.Fatal("TEST_DATABASE_URL no está definida y REQUIRE_INTEGRATION=1")
		}
		t.Skip("TEST_DATABASE_URL no está definida; se omite la integración")
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	if err := pool.Ping(context.Background()); err != nil {
		pool.Close()
		t.Fatalf("ping a TEST_DATABASE_URL: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func aplicarMigracion(t *testing.T, pool *pgxpool.Pool, name string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("../../../migrations", name))
	if err != nil {
		t.Fatalf("leer migración %s: %v", name, err)
	}
	if _, err := pool.Exec(context.Background(), string(raw), pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatalf("aplicar migración %s: %v", name, err)
	}
}

// asegurarEsquemaBase crea el esquema base y aplica 000006 de forma idempotente.
func asegurarEsquemaBase(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	var existe bool
	if err := pool.QueryRow(context.Background(), `
		SELECT to_regclass('public.watchlist_items') IS NOT NULL`).Scan(&existe); err != nil {
		t.Fatalf("comprobar esquema base: %v", err)
	}
	if !existe {
		for _, name := range []string{
			"000001_init.up.sql",
			"000002_categorias.up.sql",
			"000003_cves_indexes.up.sql",
			"000004_cursor_indexes.up.sql",
			"000005_watchlist_panel.up.sql",
		} {
			aplicarMigracion(t, pool, name)
		}
	}
	aplicarMigracion(t, pool, "000006_scan_ingestion.up.sql")
	aplicarMigracion(t, pool, "000007_cve_sources.up.sql")
	aplicarMigracion(t, pool, "000008_agent_push.up.sql")
	aplicarMigracion(t, pool, "000010_scan_host_os.up.sql")
	aplicarMigracion(t, pool, "000011_scan_findings.up.sql")
	aplicarMigracion(t, pool, "000012_panel_findings_triage_seen.up.sql")
	aplicarMigracion(t, pool, "000013_findings_cve_index.up.sql")
	aplicarMigracion(t, pool, "000014_triage_history.up.sql")
}

func scanPayload(host string, scanned time.Time, services ...ingest.Service) ingest.Payload {
	return ingest.Payload{
		ContractVersion: ingest.ContractVersion,
		Host:            host,
		AgentID:         "agent-" + host,
		ScannedAt:       scanned,
		Services:        services,
		Sources: []ingest.Source{
			{Name: "osv", UpdatedAt: scanned.Add(-time.Hour)},
		},
	}
}

func servicio(nombre, vendor, product string) ingest.Service {
	return ingest.Service{Name: nombre, CPE: &ingest.CPE{Vendor: vendor, Product: product}}
}

func limpiarHost(t *testing.T, pool *pgxpool.Pool, host string) {
	t.Helper()
	ctx := context.Background()
	pool.Exec(ctx, `DELETE FROM watchlist_items WHERE host = $1`, host)
	pool.Exec(ctx, `DELETE FROM triage_history WHERE host = $1`, host)
	pool.Exec(ctx, `DELETE FROM triage_states WHERE host = $1`, host)
	pool.Exec(ctx, `DELETE FROM host_status WHERE host = $1`, host)
	pool.Exec(ctx, `DELETE FROM scans WHERE host = $1`, host)
	pool.Exec(ctx, `DELETE FROM watchlist_items WHERE label LIKE $1 AND host IS NULL`,
		host+"/%")
}

func prepararHost(t *testing.T, pool *pgxpool.Pool, host string) {
	t.Helper()
	limpiarHost(t, pool, host)
	t.Cleanup(func() { limpiarHost(t, pool, host) })
}

func contarItemsHost(t *testing.T, pool *pgxpool.Pool, host string) int {
	t.Helper()
	var total int
	if err := pool.QueryRow(context.Background(), `
		SELECT count(*) FROM watchlist_items
		WHERE origin = 'scan' AND host = $1 AND deleted_at IS NULL`,
		host).Scan(&total); err != nil {
		t.Fatalf("contar items de %s: %v", host, err)
	}
	return total
}

func contarEscaneosHost(t *testing.T, pool *pgxpool.Pool, host string) int {
	t.Helper()
	var total int
	if err := pool.QueryRow(context.Background(), `
		SELECT count(*) FROM scans WHERE host = $1`, host).Scan(&total); err != nil {
		t.Fatalf("contar escaneos de %s: %v", host, err)
	}
	return total
}

func contarHallazgosHost(t *testing.T, pool *pgxpool.Pool, host string) int {
	t.Helper()
	var total int
	if err := pool.QueryRow(context.Background(), `
		SELECT count(*) FROM findings WHERE host = $1`, host).Scan(&total); err != nil {
		t.Fatalf("contar hallazgos de %s: %v", host, err)
	}
	return total
}
