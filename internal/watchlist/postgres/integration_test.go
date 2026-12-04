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

// TestIntegracionPanelPaginacionSinOmitir cubre el caso que rompía el paginado
// por "hasta": la página 1 termina en CRITICAL y la 2 trae HIGH posteriores.
func TestIntegracionPanelPaginacionSinOmitir(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	store := New(pool)
	etiqueta := "panel integracion"

	limpiar := func() {
		pool.Exec(context.Background(),
			`DELETE FROM cves WHERE cve_id LIKE 'cve-2099-81%'`)
		pool.Exec(context.Background(),
			`DELETE FROM watchlist_items WHERE label = $1`, etiqueta)
	}
	limpiar()
	// La tabla es descartable: se aísla la watchlist para que el total de la
	// paginación corresponda solo a las 150 CVEs de este test.
	if _, err := pool.Exec(ctx, `DELETE FROM watchlist_items`); err != nil {
		t.Fatalf("aislar watchlist: %v", err)
	}
	t.Cleanup(func() {
		limpiar()
		aplicarSeed(t, pool)
	})

	if _, err := store.Create(ctx, watchlist.ItemInput{
		Label: etiqueta, Vendor: "panelvendor", Product: "panelprod",
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO cves (cve_id, descripcion, severidad, producto,
		                  fecha_publicacion, vendor, product, cvss_score)
		SELECT 'cve-2099-81' || lpad(i::text, 3, '0'), 'panel ' || i,
		       CASE WHEN i < 100 THEN 'CRITICAL' ELSE 'HIGH' END,
		       'panelprod',
		       CASE WHEN i < 100
		            THEN timestamptz '2026-01-01' + (i || ' hours')::interval
		            ELSE timestamptz '2026-06-01' + ((i - 100) || ' hours')::interval
		       END,
		       'panelvendor', 'panelprod', 9.0
		FROM generate_series(0, 149) AS i`); err != nil {
		t.Fatalf("insertar CVEs: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO cve_products (cve_id, vendor, product, cpe)
		SELECT cve_id, vendor, product, 'cpe:2.3:a:panelvendor:panelprod:1'
		FROM cves WHERE cve_id LIKE 'cve-2099-81%'`); err != nil {
		t.Fatalf("insertar productos: %v", err)
	}

	pagina1, err := store.MatchesPanel(ctx, watchlist.PanelFilter{})
	if err != nil {
		t.Fatalf("página 1: %v", err)
	}
	if len(pagina1.Items) != 100 || pagina1.Total != 150 {
		t.Fatalf("página 1 = %d filas, total %d; esperado 100/150",
			len(pagina1.Items), pagina1.Total)
	}
	ultima := pagina1.Items[len(pagina1.Items)-1]
	cursor := &watchlist.PanelCursor{
		Rank:  watchlist.RangoSeveridad(ultima.Severidad),
		Fecha: ultima.Fecha, FechaNula: ultima.Fecha == nil, CVEID: ultima.CVEID,
	}

	pagina2, err := store.MatchesPanel(ctx, watchlist.PanelFilter{Cursor: cursor})
	if err != nil {
		t.Fatalf("página 2: %v", err)
	}
	if len(pagina2.Items) != 50 || pagina2.Total != 150 {
		t.Fatalf("página 2 = %d filas, total %d; esperado 50/150",
			len(pagina2.Items), pagina2.Total)
	}

	vistos := make(map[string]bool)
	for _, item := range append(pagina1.Items, pagina2.Items...) {
		if vistos[item.CVEID] {
			t.Fatalf("CVE repetida entre páginas: %s", item.CVEID)
		}
		vistos[item.CVEID] = true
	}
	if len(vistos) != 150 {
		t.Fatalf("CVEs distintas = %d, esperado 150", len(vistos))
	}
	for _, item := range pagina2.Items {
		if item.Severidad != "HIGH" {
			t.Fatalf("página 2 incluyó %s (%s)", item.CVEID, item.Severidad)
		}
	}

	filtrado, err := store.MatchesPanel(ctx, watchlist.PanelFilter{Severidad: "high"})
	if err != nil {
		t.Fatalf("filtro HIGH: %v", err)
	}
	if filtrado.Total != 50 || len(filtrado.Items) != 50 {
		t.Fatalf("filtro HIGH = %d/%d, esperado 50/50",
			len(filtrado.Items), filtrado.Total)
	}

	detalle, err := store.DetalleCVE(ctx, "CVE-2099-81000")
	if err != nil {
		t.Fatalf("DetalleCVE: %v", err)
	}
	if len(detalle.Productos) != 1 || detalle.Productos[0].Vendor != "panelvendor" {
		t.Fatalf("productos = %+v", detalle.Productos)
	}
	if len(detalle.Matches) != 1 || detalle.Matches[0].Label != etiqueta {
		t.Fatalf("matches = %+v", detalle.Matches)
	}
}
