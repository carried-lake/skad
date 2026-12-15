//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/fabian/skad/internal/watchlist"
)

func TestWatchlistSoftDelete(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	store := New(pool)

	const cveID = "cve-2099-9876"
	const vendor = "wlsoftvendor"
	const product = "wlsoftprod"
	etiquetas := []string{"wlsoft target", "wlsoft alias origen"}
	limpiar := func() {
		pool.Exec(context.Background(), `DELETE FROM cves WHERE cve_id = $1`, cveID)
		pool.Exec(context.Background(),
			`DELETE FROM watchlist_items WHERE label = ANY($1::text[])`, etiquetas)
		pool.Exec(context.Background(),
			`DELETE FROM watchlist_items WHERE vendor = $1`, vendor)
	}
	limpiar()
	t.Cleanup(limpiar)

	if _, err := pool.Exec(ctx, `
		INSERT INTO cves (cve_id, descripcion, severidad, producto,
		                  fecha_publicacion, vendor, product, cvss_score)
		VALUES ($1, 'softdelete demo', 'HIGH', $3, now(), $2, $3, 7.5)`,
		cveID, vendor, product); err != nil {
		t.Fatalf("insertar CVE: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO cve_products (cve_id, vendor, product, cpe)
		VALUES ($1, $2, $3, 'cpe:2.3:a:wlsoftvendor:wlsoftprod:1')`,
		cveID, vendor, product); err != nil {
		t.Fatalf("insertar producto: %v", err)
	}

	item, err := store.Create(ctx, watchlist.ItemInput{
		Label: "wlsoft target", Vendor: vendor, Product: product,
		Aliases: "wlsoftalias",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := store.Create(ctx, watchlist.ItemInput{
		Label: "wlsoft alias origen", Vendor: vendor, Product: product,
	}); err != nil {
		t.Fatalf("Create alias origen: %v", err)
	}
	if _, err := store.Create(ctx, watchlist.ItemInput{
		Label: "wlsoft conflicto", Aliases: "wlsoft alias origen",
	}); !errors.Is(err, watchlist.ErrValidacion) {
		t.Fatalf("conflicto de alias activo = %v, quiero ErrValidacion", err)
	}

	res, err := store.MatchesPanel(ctx, watchlist.PanelFilter{Limite: 100})
	if err != nil {
		t.Fatalf("MatchesPanel: %v", err)
	}
	encontrada := false
	for _, item := range res.Items {
		if item.CVEID == cveID {
			encontrada = true
		}
	}
	if !encontrada {
		t.Fatal("la CVE debía matchear antes de la baja")
	}
	total, err := store.ContarMatchesEtiqueta(ctx, item.ID)
	if err != nil || total == 0 {
		t.Fatalf("ContarMatchesEtiqueta antes = %d, %v", total, err)
	}
	detalle, err := store.DetalleCVE(ctx, cveID)
	if err != nil || len(detalle.Matches) == 0 {
		t.Fatalf("DetalleCVE antes = %+v, %v", detalle, err)
	}

	if err := store.Delete(ctx, item.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := store.Delete(ctx, item.ID); !errors.Is(err, watchlist.ErrNoEncontrado) {
		t.Fatalf("segunda baja = %v, quiero ErrNoEncontrado", err)
	}

	var deletedAt *string
	if err := pool.QueryRow(ctx, `
		SELECT deleted_at::text FROM watchlist_items WHERE id = $1::uuid`, item.ID).
		Scan(&deletedAt); err != nil {
		t.Fatalf("leer deleted_at: %v", err)
	}
	if deletedAt == nil {
		t.Fatal("la fila debía quedar con deleted_at")
	}

	items, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	for _, listado := range items {
		if listado.ID == item.ID {
			t.Fatal("List no debe devolver el ítem borrado")
		}
	}

	res, err = store.MatchesPanel(ctx, watchlist.PanelFilter{Limite: 100})
	if err != nil {
		t.Fatalf("MatchesPanel tras baja: %v", err)
	}
	for _, match := range res.Items {
		if match.CVEID == cveID {
			for _, m := range match.Matches {
				if m.Label == "wlsoft target" {
					t.Fatalf("la CVE sigue matcheando por etiqueta borrada: %+v", match)
				}
			}
		}
	}
	total, err = store.ContarMatchesEtiqueta(ctx, item.ID)
	if err != nil || total != 0 {
		t.Fatalf("ContarMatchesEtiqueta tras baja = %d, %v; quiero 0", total, err)
	}
	detalle, err = store.DetalleCVE(ctx, cveID)
	if err != nil {
		t.Fatalf("DetalleCVE tras baja: %v", err)
	}
	for _, match := range detalle.Matches {
		if match.Label == "wlsoft target" {
			t.Fatalf("DetalleCVE devuelve etiqueta borrada: %+v", detalle.Matches)
		}
	}

	reusable, err := store.Create(ctx, watchlist.ItemInput{
		Label: "wlsoft target", Vendor: vendor, Product: product,
	})
	if err != nil {
		t.Fatalf("reutilizar etiqueta tras baja: %v", err)
	}
	if reusable.ID == item.ID {
		t.Fatal("la etiqueta reutilizada debía crear una fila nueva")
	}

	// Buscar el item de alias origen (etiqueta "wlsoft alias origen").
	var idAlias string
	if err := pool.QueryRow(ctx, `
		SELECT id::text FROM watchlist_items
		WHERE label = 'wlsoft alias origen' AND deleted_at IS NULL`).Scan(&idAlias); err == nil {
		if err := store.Delete(ctx, idAlias); err != nil {
			t.Fatalf("borrar origen activo: %v", err)
		}
	}
	if _, err := store.Create(ctx, watchlist.ItemInput{
		Label: "wlsoft reutiliza alias", Aliases: "wlsoft alias origen",
	}); err != nil {
		t.Fatalf("alias de ítem borrado no debía bloquear: %v", err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(),
			`DELETE FROM watchlist_items WHERE label = 'wlsoft reutiliza alias'`)
	})
}
