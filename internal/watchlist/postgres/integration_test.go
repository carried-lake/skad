//go:build integration

package postgres

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/watchlist"
	"github.com/jackc/pgx/v5/pgxpool"
)

var etiquetasSeed = []string{"php", "apache http server", "postgresql"}

func integrationPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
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

func aplicarSeed(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	contenido, err := os.ReadFile("../../../migrations/seed_watchlist.sql")
	if err != nil {
		t.Fatalf("leer seed: %v", err)
	}
	for _, sentencia := range strings.Split(string(contenido), ";") {
		sentencia = strings.TrimSpace(sentencia)
		if sentencia == "" {
			continue
		}
		if _, err := pool.Exec(context.Background(), sentencia); err != nil {
			t.Fatalf("aplicar seed: %v\n%s", err, sentencia)
		}
	}
}

func TestSeedIdempotente(t *testing.T) {
	pool := integrationPool(t)
	aplicarSeed(t, pool)
	aplicarSeed(t, pool)

	ctx := context.Background()
	var items int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM watchlist_items WHERE label = ANY($1)`,
		etiquetasSeed).Scan(&items); err != nil {
		t.Fatalf("contar ítems: %v", err)
	}
	if items != 3 {
		t.Fatalf("ítems del seed = %d, esperado 3", items)
	}

	var aliases int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM watchlist_aliases a
		JOIN watchlist_items i ON i.id = a.watchlist_item_id
		WHERE i.label = ANY($1)`, etiquetasSeed).Scan(&aliases); err != nil {
		t.Fatalf("contar aliases: %v", err)
	}
	if aliases != 7 {
		t.Fatalf("aliases del seed = %d, esperado 7", aliases)
	}
}

func TestIntegracionCreateListDelete(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	store := New(pool)
	etiquetas := []string{"integracion f2", "integracion f2 vendor"}
	limpiar := func() {
		pool.Exec(context.Background(),
			`DELETE FROM watchlist_items WHERE label = ANY($1)`, etiquetas)
	}
	limpiar()
	t.Cleanup(limpiar)

	creado, err := store.Create(ctx, watchlist.ItemInput{
		Label: "  Integración   F2 ", Vendor: " Acme ", Product: "Widget",
		Aliases: "widget, Acme-Widget, widget",
	})
	if err != nil {
		t.Fatalf("Create con aliases: %v", err)
	}
	if creado.Label != "integración f2" || creado.Mode != watchlist.ModoExact ||
		creado.Vendor != "acme" || creado.Product != "widget" ||
		strings.Join(creado.Aliases, ",") != "acme-widget,widget" {
		t.Fatalf("creado = %+v", creado)
	}
	if _, err := store.Create(ctx, watchlist.ItemInput{
		Label: "Integración F2", Vendor: "acme", Product: "widget",
	}); !errors.Is(err, watchlist.ErrEtiquetaDuplicada) {
		t.Fatalf("duplicado = %v, esperado ErrEtiquetaDuplicada", err)
	}

	solovendor, err := store.Create(ctx, watchlist.ItemInput{
		Label: "Integración F2 Vendor", Vendor: "Acme",
	})
	if err != nil {
		t.Fatalf("Create sin aliases: %v", err)
	}
	if solovendor.Mode != watchlist.ModoVendor || len(solovendor.Aliases) != 0 {
		t.Fatalf("solo vendor = %+v", solovendor)
	}

	items, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	encontrados := 0
	for _, item := range items {
		if item.Label == "integración f2" {
			encontrados++
			if strings.Join(item.Aliases, ",") != "acme-widget,widget" {
				t.Fatalf("aliases listados = %v", item.Aliases)
			}
		}
	}
	if encontrados != 1 {
		t.Fatalf("ítems listados = %d, esperado 1", encontrados)
	}

	for _, id := range []string{creado.ID, solovendor.ID} {
		if err := store.Delete(ctx, id); err != nil {
			t.Fatalf("Delete %s: %v", id, err)
		}
		if err := store.Delete(ctx, id); !errors.Is(err, watchlist.ErrNoEncontrado) {
			t.Fatalf("segunda baja = %v, esperado ErrNoEncontrado", err)
		}
	}
}

func TestIntegracionMatchesConDatosReales(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	ids := []string{"CVE-2099-9001", "CVE-2099-9002", "CVE-2099-9003", "CVE-2099-9004"}
	esperados := ids[:3]

	limpiar := func() {
		if _, err := pool.Exec(context.Background(),
			`DELETE FROM cves WHERE cve_id = ANY($1)`, ids); err != nil {
			t.Logf("limpiar CVEs: %v", err)
		}
	}
	limpiar()
	t.Cleanup(limpiar)

	if _, err := pool.Exec(ctx, `
		INSERT INTO cves (cve_id, descripcion, severidad, producto,
		                  fecha_publicacion, vendor, product, cvss_score)
		VALUES
			('CVE-2099-9001', 'php demo', 'HIGH', 'php', now(), 'php', 'php', 7.5),
			('CVE-2099-9002', 'pg demo', 'CRITICAL', 'postgresql', now(),
			 'postgresql', 'postgresql', 9.8),
			('CVE-2099-9003', 'apache demo', 'LOW', 'http_server', NULL,
			 'apache', 'http_server', 2.0),
			('CVE-2099-9004', 'parecido demo', 'MEDIUM', 'phpmyadmin', NULL,
			 'phpmyadmin', 'phpmyadmin', 5.0)`); err != nil {
		t.Fatalf("insertar CVEs: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO cve_products (cve_id, vendor, product, cpe) VALUES
			('CVE-2099-9001', 'php', 'php', 'cpe:2.3:a:php:php:1'),
			('CVE-2099-9001', 'php', 'php-fpm', 'cpe:2.3:a:php:php-fpm:1'),
			('CVE-2099-9002', 'postgresql', 'postgresql', 'cpe:2.3:a:postgresql:postgresql:1'),
			('CVE-2099-9003', 'apache', 'http_server', 'cpe:2.3:a:apache:http_server:1'),
			('CVE-2099-9004', 'phpmyadmin', 'phpmyadmin', 'cpe:2.3:a:phpmyadmin:phpmyadmin:1')
		ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("insertar productos: %v", err)
	}

	aplicarSeed(t, pool)

	res, err := New(pool).Matches(ctx)
	if err != nil {
		t.Fatalf("Matches: %v", err)
	}
	porID := make(map[string]watchlist.CVEMatch)
	for _, item := range res.Items {
		for _, id := range ids {
			if item.CVEID == id {
				porID[id] = item
			}
		}
	}
	if _, ok := porID["CVE-2099-9004"]; ok {
		t.Fatal("phpmyadmin no debe matchear con la watchlist de PHP")
	}
	if len(porID) != len(esperados) {
		t.Fatalf("coincidencias esperadas = %d, obtenidas %d", len(esperados), len(porID))
	}

	php := porID["CVE-2099-9001"]
	if len(php.Matches) != 2 || len(php.Labels) != 1 || php.Labels[0] != "php" {
		t.Fatalf("php = %+v", php)
	}
	if php.Matches[0].Mode != watchlist.ModoExact ||
		php.Matches[1].Mode != watchlist.ModoAlias ||
		php.Matches[1].Alias != "php-fpm" {
		t.Fatalf("coincidencias php = %+v", php.Matches)
	}
	if pg := porID["CVE-2099-9002"]; len(pg.Labels) != 1 || pg.Labels[0] != "postgresql" {
		t.Fatalf("postgresql = %+v", pg)
	}
	if apache := porID["CVE-2099-9003"]; len(apache.Labels) != 1 ||
		apache.Labels[0] != "apache http server" {
		t.Fatalf("apache = %+v", apache)
	}
	if res.Items[0].CVEID != "CVE-2099-9002" {
		t.Fatalf("primera fila = %s, esperado la CRITICAL", res.Items[0].CVEID)
	}
}
