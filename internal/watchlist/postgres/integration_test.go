//go:build integration

package postgres

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/fabian/skad/internal/watchlist"
	"github.com/jackc/pgx/v5/pgxpool"
)

var etiquetasSeed = []string{"php", "apache http server", "postgresql"}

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

func TestParidadWatchlistAliasContraAliasActivo(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	store := New(pool)
	etiquetas := []string{"paridad alias origen", "paridad alias conflictivo"}
	const alias = "paridad-alias-compartido"
	limpiar := func() {
		pool.Exec(ctx, `DELETE FROM watchlist_items WHERE label = ANY($1::text[])`, etiquetas)
	}
	limpiar()
	t.Cleanup(limpiar)

	if _, err := store.Create(ctx, watchlist.ItemInput{
		Label: "Paridad Alias Origen", Vendor: "paridad", Product: "origen",
		Aliases: alias,
	}); err != nil {
		t.Fatalf("Create origen: %v", err)
	}
	_, err := store.Create(ctx, watchlist.ItemInput{
		Label: "Paridad Alias Conflictivo", Aliases: " PARIDAD-ALIAS-COMPARTIDO ",
	})
	if !errors.Is(err, watchlist.ErrValidacion) {
		t.Fatalf("alias en conflicto = %v, esperado ErrValidacion", err)
	}
	if !strings.Contains(err.Error(), alias) {
		t.Fatalf("err = %q, esperado que nombre %q", err, alias)
	}

	var activos int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM watchlist_items
		WHERE label = ANY($1::text[]) AND deleted_at IS NULL`, etiquetas).Scan(&activos); err != nil {
		t.Fatalf("contar activos: %v", err)
	}
	if activos != 1 {
		t.Fatalf("activos = %d, esperado 1 sin escrituras parciales", activos)
	}
	var aliases int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM watchlist_aliases a
		JOIN watchlist_items i ON i.id = a.watchlist_item_id
		WHERE i.label = ANY($1::text[]) AND i.deleted_at IS NULL
		  AND a.alias = $2`, etiquetas, alias).Scan(&aliases); err != nil {
		t.Fatalf("contar aliases: %v", err)
	}
	if aliases != 1 {
		t.Fatalf("aliases = %d, esperado 1", aliases)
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

func TestPanelHost(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	store := New(pool)

	ids := []string{"cve-2099-8301", "cve-2099-8302", "cve-2099-8303"}
	limpiar := func() {
		pool.Exec(ctx, `DELETE FROM cves WHERE cve_id = ANY($1)`, ids)
		pool.Exec(ctx, `DELETE FROM watchlist_items WHERE label LIKE 'panel-host-%'`)
	}
	limpiar()
	t.Cleanup(limpiar)

	if _, err := pool.Exec(ctx, `
		INSERT INTO cves (cve_id, descripcion, severidad, producto,
		                  fecha_publicacion, vendor, product, cvss_score)
		VALUES
			($1, 'host a', 'CRITICAL', 'nginx', now(), 'nginx', 'nginx', 9.8),
			($2, 'manual', 'HIGH', 'php', now(), 'php', 'php', 7.5),
			($3, 'host b', 'MEDIUM', 'samba', now(), 'samba', 'samba', 5.0)`, ids[0], ids[1], ids[2]); err != nil {
		t.Fatalf("insertar CVEs: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO cve_products (cve_id, vendor, product, cpe) VALUES
			($1, 'nginx', 'nginx', 'cpe:2.3:a:nginx:nginx:1'),
			($2, 'php', 'php', 'cpe:2.3:a:php:php:1'),
			($3, 'samba', 'samba', 'cpe:2.3:a:samba:samba:1')`, ids[0], ids[1], ids[2]); err != nil {
		t.Fatalf("insertar productos: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO watchlist_items (label, vendor, product, match_mode, origin, host) VALUES
			('panel-host-ci-web-01', 'nginx', 'nginx', 'exact', 'scan', 'ci-web-01'),
			('panel-host-manual', 'php', 'php', 'exact', 'manual', NULL),
			('panel-host-ci-db-01', 'samba', 'samba', 'exact', 'scan', 'ci-db-01')`); err != nil {
		t.Fatalf("insertar watchlist: %v", err)
	}

	res, err := store.MatchesPanel(ctx, watchlist.PanelFilter{Host: "ci-web-01"})
	if err != nil {
		t.Fatalf("MatchesPanel host: %v", err)
	}
	if res.Total != 1 || res.Criticas != 1 || res.Altas != 0 || len(res.Items) != 1 ||
		res.Items[0].CVEID != "cve-2099-8301" {
		t.Fatalf("matches ci-web-01 = %+v", res)
	}
	if len(res.Items[0].Labels) != 1 || res.Items[0].Labels[0] != "panel-host-ci-web-01" {
		t.Fatalf("labels contaminadas = %+v", res.Items[0].Labels)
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
	if len(pagina1.Items) != watchlist.LimitePanel || pagina1.Total != 150 {
		t.Fatalf("página 1 = %d filas, total %d; esperado %d/150",
			len(pagina1.Items), pagina1.Total, watchlist.LimitePanel)
	}
	vistos := make(map[string]bool)
	for _, item := range pagina1.Items {
		vistos[item.CVEID] = true
	}
	ultima := pagina1.Items[len(pagina1.Items)-1]
	cursor := &watchlist.PanelCursor{
		Rank:  watchlist.RangoSeveridad(ultima.Severidad),
		Fecha: ultima.Fecha, FechaNula: ultima.Fecha == nil, CVEID: ultima.CVEID,
	}
	offset := len(pagina1.Items)
	for len(vistos) < 150 {
		pagina, err := store.MatchesPanel(ctx, watchlist.PanelFilter{Cursor: cursor})
		if err != nil {
			t.Fatalf("página siguiente: %v", err)
		}
		if len(pagina.Items) == 0 || pagina.Total != 150 {
			t.Fatalf("página siguiente = %d filas, total %d", len(pagina.Items), pagina.Total)
		}
		for _, item := range pagina.Items {
			if vistos[item.CVEID] {
				t.Fatalf("CVE repetida entre páginas: %s", item.CVEID)
			}
			vistos[item.CVEID] = true
		}
		offset += len(pagina.Items)
		ultima = pagina.Items[len(pagina.Items)-1]
		cursor = &watchlist.PanelCursor{
			Rank:  watchlist.RangoSeveridad(ultima.Severidad),
			Fecha: ultima.Fecha, FechaNula: ultima.Fecha == nil,
			CVEID: ultima.CVEID, Offset: offset,
		}
	}
	if len(vistos) != 150 {
		t.Fatalf("CVEs distintas = %d, esperado 150", len(vistos))
	}

	filtrado, err := store.MatchesPanel(ctx, watchlist.PanelFilter{Severidad: "high"})
	if err != nil {
		t.Fatalf("filtro HIGH: %v", err)
	}
	if filtrado.Total != 50 || len(filtrado.Items) != watchlist.LimitePanel {
		t.Fatalf("filtro HIGH = %d/%d, esperado %d/50",
			len(filtrado.Items), filtrado.Total, watchlist.LimitePanel)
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

func TestIntegracionMigracionNormalizaProductosCNA(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	const id = "cve-2099-9100"
	limpiar := func() {
		pool.Exec(context.Background(), `DELETE FROM cves WHERE cve_id = $1`, id)
	}
	limpiar()
	t.Cleanup(limpiar)

	if _, err := pool.Exec(ctx, `
		INSERT INTO cves (cve_id, descripcion, severidad, producto, fecha_publicacion)
		VALUES ($1, 'cna', 'HIGH', 'php', now())`, id); err != nil {
		t.Fatalf("insertar CVE: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO cve_products (cve_id, vendor, product, cpe) VALUES
			($1, 'php group', 'php', ''),
			($1, 'apache software foundation', 'apache http server', ''),
			($1, 'linux', 'linux', '')`, id); err != nil {
		t.Fatalf("insertar productos CNA: %v", err)
	}
	raw, err := os.ReadFile("../../../migrations/000009_normalize_cna_products.up.sql")
	if err != nil {
		t.Fatalf("leer migración: %v", err)
	}
	if _, err := pool.Exec(ctx, string(raw)); err != nil {
		t.Fatalf("aplicar migración: %v", err)
	}

	rows, err := pool.Query(ctx,
		`SELECT vendor, product FROM cve_products WHERE cve_id = $1 ORDER BY vendor, product`, id)
	if err != nil {
		t.Fatalf("leer productos: %v", err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var vendor, product string
		if err := rows.Scan(&vendor, &product); err != nil {
			t.Fatalf("scan: %v", err)
		}
		got = append(got, vendor+"/"+product)
	}
	want := []string{"apache/http_server", "linux/linux_kernel", "php/php"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("productos normalizados = %v, esperado %v", got, want)
	}
}
