//go:build integration

package postgres

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/scanpush"
	"github.com/fabian/skad/internal/store/sqlite"
	"github.com/fabian/skad/internal/watchlist"
)

func TestIntegracionWatchlistCentralSoloManualYScan(t *testing.T) {
	ctx := context.Background()
	pool := integrationPool(t)
	asegurarEsquemaBase(t, pool)
	const host = "it-boundary"
	prepararHost(t, pool, host)
	store := New(pool)

	const (
		localOnly   = "boundarylocal"
		localAlias  = "boundarylocal-alias"
		sharedLabel = "boundary shared"
		scanLabel   = host + "/nginx"
		cveLocal    = "cve-2099-8801"
		cveManual   = "cve-2099-8802"
		cveScan     = "cve-2099-8803"
	)
	etiquetas := []string{localOnly, localAlias, sharedLabel}
	cves := []string{cveLocal, cveManual, cveScan}
	limpiar := func() {
		pool.Exec(ctx, `DELETE FROM watchlist_items WHERE label = ANY($1::text[])`, etiquetas)
		pool.Exec(ctx, `DELETE FROM watchlist_aliases WHERE alias = ANY($1::text[])`, etiquetas)
		pool.Exec(ctx, `DELETE FROM cves WHERE cve_id = ANY($1::text[])`, cves)
	}
	limpiar()
	t.Cleanup(limpiar)

	local, err := sqlite.Open(filepath.Join(t.TempDir(), "local.db"))
	if err != nil {
		t.Fatalf("abrir SQLite local: %v", err)
	}
	t.Cleanup(func() {
		if err := local.Close(); err != nil {
			t.Errorf("cerrar SQLite local: %v", err)
		}
	})
	if _, err := local.WatchlistAdd(ctx, localOnly, []string{localAlias}); err != nil {
		t.Fatalf("watchlist local: %v", err)
	}
	sharedLocal, err := local.WatchlistAdd(ctx, sharedLabel, []string{"shared-local-alias"})
	if err != nil {
		t.Fatalf("watchlist local compartida: %v", err)
	}
	localAntes, err := local.WatchlistAll(ctx)
	if err != nil {
		t.Fatalf("leer watchlist local: %v", err)
	}

	manual, err := store.Create(ctx, watchlist.ItemInput{
		Label: sharedLabel, Vendor: "acme", Product: "widget",
	})
	if err != nil {
		t.Fatalf("crear ítem manual central: %v", err)
	}
	localTrasManual, err := local.WatchlistAll(ctx)
	if err != nil {
		t.Fatalf("leer watchlist local tras manual: %v", err)
	}
	if !reflect.DeepEqual(localTrasManual, localAntes) {
		t.Fatalf("el ítem central modificó la watchlist local: %#v", localTrasManual)
	}

	scanned := hora(6, 12)
	service := discovery.Service{
		Name: "nginx", Kind: "systemd", Version: "1.24.0", Product: "nginx",
		CPE: &discovery.CPE{Vendor: "nginx", Product: "nginx"},
	}
	payload := scanpush.BuildPayload(inventory.Output{
		Inventory: &discovery.Inventory{
			Services: []discovery.Service{service},
			All:      []discovery.Service{service},
		},
		Host: host, AgentID: "agent-" + host, ScannedAt: scanned,
	}, nil)
	resultado, err := store.IngestScan(ctx, payload)
	if err != nil {
		t.Fatalf("IngestScan: %v", err)
	}
	if resultado.Mapped != 1 || resultado.Replaced != 1 {
		t.Fatalf("resultado de ingesta = %+v", resultado)
	}

	centrales, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List central: %v", err)
	}
	porEtiqueta := make(map[string]watchlist.Item)
	for _, item := range centrales {
		if item.Origin != "manual" && item.Origin != "scan" {
			t.Fatalf("origen inválido en watchlist central: %+v", item)
		}
		if (item.Origin == "manual" && item.Host != "") ||
			(item.Origin == "scan" && item.Host == "") {
			t.Fatalf("origen/host incoherente en watchlist central: %+v", item)
		}
		if item.Label == sharedLabel || item.Label == scanLabel ||
			item.Label == localOnly || item.Label == localAlias {
			porEtiqueta[item.Label] = item
		}
	}
	if item, ok := porEtiqueta[sharedLabel]; !ok || item.Origin != "manual" || item.Host != "" {
		t.Fatalf("manual central = %+v/%v", item, ok)
	}
	if item, ok := porEtiqueta[scanLabel]; !ok || item.Origin != "scan" || item.Host != host {
		t.Fatalf("scan central = %+v/%v", item, ok)
	}
	if _, ok := porEtiqueta[localOnly]; ok {
		t.Fatal("un ítem local apareció como etiqueta central")
	}
	if _, ok := porEtiqueta[localAlias]; ok {
		t.Fatal("un alias local apareció como etiqueta central")
	}
	var fugas int
	if err := pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM watchlist_items WHERE label = ANY($1::text[]))
		     + (SELECT count(*) FROM watchlist_aliases WHERE alias = ANY($1::text[]))`,
		[]string{localOnly, localAlias}).Scan(&fugas); err != nil {
		t.Fatalf("comprobar fugas locales: %v", err)
	}
	if fugas != 0 {
		t.Fatalf("la watchlist central contiene %d entradas locales", fugas)
	}

	if _, err := pool.Exec(ctx, `
		INSERT INTO cves (cve_id, descripcion, severidad, producto,
		                  fecha_publicacion, vendor, product, cvss_score)
		VALUES
			($1, 'solo local', 'HIGH', 'boundarylocal', now(), 'boundarylocal', 'boundarylocal', 7.5),
			($2, 'manual central', 'HIGH', 'widget', now(), 'acme', 'widget', 7.5),
			($3, 'scan central', 'HIGH', 'nginx', now(), 'nginx', 'nginx', 7.5)`,
		cveLocal, cveManual, cveScan); err != nil {
		t.Fatalf("insertar CVEs: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO cve_products (cve_id, vendor, product, cpe) VALUES
			($1, 'boundarylocal', 'boundarylocal', 'cpe:2.3:a:boundarylocal:boundarylocal:1'),
			($2, 'acme', 'widget', 'cpe:2.3:a:acme:widget:1'),
			($3, 'nginx', 'nginx', 'cpe:2.3:a:nginx:nginx:1')`,
		cveLocal, cveManual, cveScan); err != nil {
		t.Fatalf("insertar productos: %v", err)
	}
	matches, err := store.Matches(ctx)
	if err != nil {
		t.Fatalf("Matches: %v", err)
	}
	porCVE := make(map[string]watchlist.CVEMatch)
	for _, match := range matches.Items {
		porCVE[match.CVEID] = match
	}
	if _, ok := porCVE[cveLocal]; ok {
		t.Fatal("el matching central usó el ítem local")
	}
	if match, ok := porCVE[cveManual]; !ok || !contains(match.Labels, sharedLabel) {
		t.Fatalf("match manual central = %+v/%v", match, ok)
	}
	if match, ok := porCVE[cveScan]; !ok || !contains(match.Labels, scanLabel) {
		t.Fatalf("match scan central = %+v/%v", match, ok)
	}

	if err := local.WatchlistDelete(ctx, sharedLocal.ID); err != nil {
		t.Fatalf("borrar ítem local compartido: %v", err)
	}
	centralTrasBorradoLocal, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List tras borrado local: %v", err)
	}
	if !contieneEtiqueta(centralTrasBorradoLocal, sharedLabel) {
		t.Fatal("borrar el ítem local afectó al manual central")
	}
	readded, err := local.WatchlistAdd(ctx, sharedLabel, []string{"shared-local-alias"})
	if err != nil {
		t.Fatalf("recrear ítem local compartido: %v", err)
	}
	if err := store.Delete(ctx, manual.ID); err != nil {
		t.Fatalf("borrar manual central: %v", err)
	}
	localFinal, err := local.WatchlistAll(ctx)
	if err != nil {
		t.Fatalf("leer watchlist local final: %v", err)
	}
	if !contieneLocal(localFinal, readded.ID, sharedLabel) {
		t.Fatal("borrar el ítem central afectó a la watchlist local")
	}
	localTrasScan, err := local.WatchlistAll(ctx)
	if err != nil {
		t.Fatalf("leer watchlist local tras push: %v", err)
	}
	if len(localTrasScan) != 2 {
		t.Fatalf("la watchlist local cambió tras el push: %#v", localTrasScan)
	}
}

func contains(valores []string, buscado string) bool {
	for _, valor := range valores {
		if valor == buscado {
			return true
		}
	}
	return false
}

func contieneEtiqueta(items []watchlist.Item, etiqueta string) bool {
	for _, item := range items {
		if item.Label == etiqueta {
			return true
		}
	}
	return false
}

func contieneLocal(items []watchlist.LocalItem, id int64, etiqueta string) bool {
	for _, item := range items {
		if item.ID == id && item.Label == etiqueta {
			return true
		}
	}
	return false
}
