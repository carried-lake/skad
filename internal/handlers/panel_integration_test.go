//go:build integration

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/watchlist/postgres"
)

// TestIntegracionPanelPerformance valida la aceptación de F3: 1.000 CVEs y 20
// etiquetas, respuesta del panel por debajo de 1 segundo.
func TestIntegracionPanelPerformance(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	limpiar := func() {
		pool.Exec(context.Background(), `DELETE FROM cves WHERE cve_id LIKE 'cve-2099-82%'`)
		pool.Exec(context.Background(), `DELETE FROM watchlist_items WHERE label LIKE 'perf panel %'`)
	}
	limpiar()
	t.Cleanup(limpiar)

	if _, err := pool.Exec(ctx, `
		INSERT INTO watchlist_items (label, vendor, product, match_mode)
		SELECT 'perf panel ' || i, 'perfvendor' || i, 'perfprod', 'exact'
		FROM generate_series(0, 19) AS i`); err != nil {
		t.Fatalf("insertar watchlist: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO cves (cve_id, descripcion, severidad, producto,
		                  fecha_publicacion, vendor, product, cvss_score)
		SELECT 'cve-2099-82' || lpad(i::text, 4, '0'), 'perf ' || i,
		       (ARRAY['CRITICAL','HIGH','MEDIUM','LOW'])[1 + (i % 4)],
		       'perfprod',
		       timestamptz '2026-01-01' + (i || ' hours')::interval,
		       'perfvendor' || (i % 20), 'perfprod', 7.5
		FROM generate_series(0, 999) AS i`); err != nil {
		t.Fatalf("insertar CVEs: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO cve_products (cve_id, vendor, product, cpe)
		SELECT cve_id, vendor, product, 'cpe:2.3:a:' || vendor || ':perfprod:1'
		FROM cves WHERE cve_id LIKE 'cve-2099-82%'`); err != nil {
		t.Fatalf("insertar productos: %v", err)
	}

	handler := NewPanelHandler(postgres.New(pool), nil, time.UTC, nil)
	rec := httptest.NewRecorder()
	inicio := time.Now()
	handler.Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	duracion := time.Since(inicio)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	t.Logf("panel con 1.000 CVEs y 20 etiquetas: %s", duracion)
	if duracion > time.Second {
		t.Fatalf("el panel tardó %s, debe ser menor a 1s", duracion)
	}
}
