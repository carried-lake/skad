//go:build integration

package handlers

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/cvesources"
	"github.com/fabian/api-noticias-y-cves/internal/nvd"
	"github.com/jackc/pgx/v5/pgxpool"
)

func aplicarMigraciones(t *testing.T, pool *pgxpool.Pool, hasta int) {
	t.Helper()
	files, err := filepath.Glob("../../migrations/0*_*.up.sql")
	if err != nil {
		t.Fatalf("buscar migraciones: %v", err)
	}
	sort.Strings(files)
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("leer %s: %v", file, err)
		}
		if _, err := pool.Exec(context.Background(), string(raw)); err != nil {
			// Las migraciones viejas no son idempotentes; el test solo
			// necesita que el esquema exista.
			if strings.Contains(err.Error(), "already exists") {
				continue
			}
			t.Fatalf("aplicar %s: %v", file, err)
		}
	}
}

func columnaExiste(t *testing.T, pool *pgxpool.Pool, table, column string) bool {
	t.Helper()
	var exists bool
	err := pool.QueryRow(context.Background(),
		`SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2)`,
		table, column).Scan(&exists)
	if err != nil {
		t.Fatalf("consultar columna %s.%s: %v", table, column, err)
	}
	return exists
}

func tablaExiste(t *testing.T, pool *pgxpool.Pool, table string) bool {
	t.Helper()
	var exists bool
	err := pool.QueryRow(context.Background(),
		`SELECT to_regclass($1) IS NOT NULL`, "public."+table).Scan(&exists)
	if err != nil {
		t.Fatalf("consultar tabla %s: %v", table, err)
	}
	return exists
}

func TestMigracionCVESources(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	aplicarMigraciones(t, pool, 7)

	if !columnaExiste(t, pool, "cves", "source") || !columnaExiste(t, pool, "cves", "provenance") {
		t.Fatal("faltan columnas de procedencia tras la migración")
	}
	if !tablaExiste(t, pool, "cve_source_attempts") {
		t.Fatal("falta cve_source_attempts")
	}

	up, err := os.ReadFile("../../migrations/000007_cve_sources.up.sql")
	if err != nil {
		t.Fatalf("leer up: %v", err)
	}
	if _, err := pool.Exec(ctx, string(up)); err != nil {
		t.Fatalf("migración no idempotente: %v", err)
	}

	down, err := os.ReadFile("../../migrations/000007_cve_sources.down.sql")
	if err != nil {
		t.Fatalf("leer down: %v", err)
	}
	if _, err := pool.Exec(ctx, string(down)); err != nil {
		t.Fatalf("aplicar down: %v", err)
	}
	if columnaExiste(t, pool, "cves", "source") || tablaExiste(t, pool, "cve_source_attempts") {
		t.Fatal("el down no eliminó columnas ni tabla")
	}

	if _, err := pool.Exec(ctx, string(up)); err != nil {
		t.Fatalf("reaplicar up: %v", err)
	}
}

func TestPersistProcedenciaIdempotente(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	aplicarMigraciones(t, pool, 7)

	const id = "cve-2099-0100"
	limpiarCVE(t, pool, id)

	primera := time.Date(2099, 1, 2, 3, 4, 5, 0, time.UTC)
	segunda := primera.Add(2 * time.Hour)
	score := 8.8
	cve := nvd.CVE{
		ID: id, Description: "con procedencia", Severity: "HIGH",
		Product: "http_server", Vendor: "apache",
		CVSSScore: &score, CVSSVector: "CVSS:3.1/X",
		Published: primera, LastModified: primera,
		Source: cvesources.SourceCIRCL,
		Provenance: map[string]string{
			"description": "circl", "severity": "circl", "cvss": "nvd",
		},
	}
	h := &CVESyncHandler{Pool: pool}
	if n, err := h.persistBatch(ctx, []nvd.CVE{cve}); err != nil || n != 1 {
		t.Fatalf("persistBatch = %d, %v", n, err)
	}

	cve.LastModified = segunda
	if n, err := h.persistBatch(ctx, []nvd.CVE{cve}); err != nil || n != 1 {
		t.Fatalf("persistBatch segunda = %d, %v", n, err)
	}

	var source string
	var fetched time.Time
	if err := pool.QueryRow(ctx,
		`SELECT source, source_updated_at FROM cves WHERE cve_id = $1`, id).
		Scan(&source, &fetched); err != nil {
		t.Fatalf("leer cves: %v", err)
	}
	if source != "circl" || !fetched.Equal(segunda) {
		t.Errorf("source=%q fetched=%v", source, fetched)
	}

	var attempts int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM cve_source_attempts WHERE cve_id = $1`, id).Scan(&attempts); err != nil {
		t.Fatalf("contar intentos: %v", err)
	}
	if attempts != 1 {
		t.Errorf("intentos = %d, quería 1", attempts)
	}

	var cves int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM cves WHERE cve_id = $1`, id).Scan(&cves); err != nil {
		t.Fatalf("contar cves: %v", err)
	}
	if cves != 1 {
		t.Errorf("filas = %d, quería 1", cves)
	}
}
