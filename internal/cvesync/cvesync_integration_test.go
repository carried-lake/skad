//go:build integration

package cvesync

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/fabian/skad/internal/nvd"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestIntegracionPersistReemplazaProductos valida el SQL real del upsert contra
// Postgres. Requiere TEST_DATABASE_URL apuntando a una base con las migraciones
// aplicadas; sin la variable se salta.
func TestIntegracionPersistReemplazaProductos(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	const id = "cve-2099-0001"

	limpiarCVE(t, pool, id)

	h := New(Config{Pool: pool})
	publicado := time.Date(2099, 1, 2, 3, 4, 5, 0, time.UTC)
	primera := nvd.CVE{
		ID: id, Description: "primera", Severity: "high",
		Vendor: "apache", Product: "http_server", Published: publicado, LastModified: publicado,
		Products: []nvd.Product{
			{Vendor: "apache", Product: "http_server", CPE: "cpe:2.3:a:apache:http_server:1"},
			{Vendor: "php", Product: "php", CPE: "cpe:2.3:a:php:php:1"},
		},
	}
	if n, err := h.persistBatch(ctx, []nvd.CVE{primera}); err != nil || n != 1 {
		t.Fatalf("persistBatch inicial = %d, %v", n, err)
	}

	var vendor, product, severidad string
	if err := pool.QueryRow(ctx,
		`SELECT vendor, product, severidad FROM cves WHERE cve_id = $1`, id).
		Scan(&vendor, &product, &severidad); err != nil {
		t.Fatalf("leer CVE: %v", err)
	}
	if vendor != "apache" || product != "http_server" || severidad != "HIGH" {
		t.Fatalf("fila = %q/%q/%q", vendor, product, severidad)
	}
	if n := contarProductos(t, pool, id); n != 2 {
		t.Fatalf("productos = %d, esperado 2", n)
	}

	segunda := primera
	segunda.Products = []nvd.Product{{Vendor: "php", Product: "php", CPE: "cpe:2.3:a:php:php:2"}}
	if n, err := h.persistBatch(ctx, []nvd.CVE{segunda}); err != nil || n != 1 {
		t.Fatalf("persistBatch segundo = %d, %v", n, err)
	}
	if n := contarProductos(t, pool, id); n != 1 {
		t.Fatalf("productos tras re-sync = %d, esperado 1", n)
	}
	var cpe string
	if err := pool.QueryRow(ctx,
		`SELECT cpe FROM cve_products WHERE cve_id = $1`, id).Scan(&cpe); err != nil {
		t.Fatalf("leer producto: %v", err)
	}
	if cpe != "cpe:2.3:a:php:php:2" {
		t.Fatalf("cpe = %q, esperado el nuevo", cpe)
	}
}

// TestIntegracionBackfillEnriqueceVieja comprueba que una fila con solo
// producto pasa a tener vendor/product/productos y que la segunda corrida ya no
// la consulta.
func TestIntegracionBackfillEnriqueceVieja(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	const id = "cve-2099-0002"

	limpiarCVE(t, pool, id)
	// El backfill no recibe un filtro: para que el test sea determinista se
	// limpian los candidatos de la base descartable antes de insertar el propio.
	if _, err := pool.Exec(ctx,
		`DELETE FROM cves WHERE vendor IS NULL AND product IS NULL`); err != nil {
		t.Fatalf("limpiar candidatos de backfill: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO cves (cve_id, descripcion, severidad, producto, fecha_publicacion)
		 VALUES ($1, 'vieja', 'HIGH', 'PHP 8', '2020-01-01T00:00:00Z')`, id); err != nil {
		t.Fatalf("insertar CVE vieja: %v", err)
	}

	fuente := &fakeBackfillSource{cves: map[string]*nvd.CVE{
		id: {
			ID: id, Description: "enriquecida", Severity: "HIGH",
			Vendor: "php", Product: "php", Published: time.Now().UTC(),
			LastModified: time.Now().UTC(),
			Products:     []nvd.Product{{Vendor: "php", Product: "php", CPE: "cpe:2.3:a:php:php:8.2"}},
		},
	}}
	h := New(Config{Pool: pool, Client: fuente})

	n, err := h.Backfill(ctx, 100)
	if err != nil {
		t.Fatalf("Backfill: %v", err)
	}
	if n != 1 {
		t.Fatalf("enriquecidas = %d, esperado 1", n)
	}

	var vendor, product string
	if err := pool.QueryRow(ctx,
		`SELECT vendor, product FROM cves WHERE cve_id = $1`, id).Scan(&vendor, &product); err != nil {
		t.Fatalf("leer CVE enriquecida: %v", err)
	}
	if vendor != "php" || product != "php" {
		t.Fatalf("vendor/product = %q/%q, esperado php/php", vendor, product)
	}
	if n := contarProductos(t, pool, id); n != 1 {
		t.Fatalf("productos = %d, esperado 1", n)
	}

	n, err = h.Backfill(ctx, 100)
	if err != nil {
		t.Fatalf("segundo Backfill: %v", err)
	}
	if n != 0 {
		t.Fatalf("segunda corrida enriquecidas = %d, esperado 0", n)
	}
	if len(fuente.calls) != 1 {
		t.Fatalf("llamadas a NVD = %v, esperado solo la primera CVE", fuente.calls)
	}
}

func integrationPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		if os.Getenv("REQUIRE_INTEGRATION") == "1" {
			t.Fatal("TEST_DATABASE_URL no está definida y REQUIRE_INTEGRATION=1")
		}
		t.Skip("TEST_DATABASE_URL no está definida; se omite la integración")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("ping a TEST_DATABASE_URL: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func limpiarCVE(t *testing.T, pool *pgxpool.Pool, id string) {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `DELETE FROM cves WHERE cve_id = $1`, id); err != nil {
		t.Fatalf("limpiar %s: %v", id, err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM cves WHERE cve_id = $1`, id)
	})
}

func contarProductos(t *testing.T, pool *pgxpool.Pool, id string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM cve_products WHERE cve_id = $1`, id).Scan(&n); err != nil {
		t.Fatalf("contar productos: %v", err)
	}
	return n
}
