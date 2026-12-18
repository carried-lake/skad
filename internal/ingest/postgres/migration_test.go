//go:build integration

package postgres

import (
	"context"
	"testing"
)

func TestMigracionScanHostOS(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)

	aplicarMigracion(t, pool, "000010_scan_host_os.down.sql")
	aplicarMigracion(t, pool, "000010_scan_host_os.up.sql")
	aplicarMigracion(t, pool, "000010_scan_host_os.up.sql")

	for _, columna := range []string{
		"distro", "os_name", "os_version", "os_build", "os_architecture",
		"package_backend", "package_source",
	} {
		var existe bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = 'public' AND table_name = 'scans'
				  AND column_name = $1)`, columna).Scan(&existe); err != nil {
			t.Fatalf("comprobar columna scans.%s: %v", columna, err)
		}
		if !existe {
			t.Fatalf("falta la columna scans.%s", columna)
		}
	}
}

func TestMigracionScanIngestion(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)

	// Vuelve al esquema previo para probar una fila que ya existía.
	aplicarMigracion(t, pool, "000006_scan_ingestion.down.sql")

	const etiqueta = "migracion scan ingestion"
	pool.Exec(ctx, `DELETE FROM watchlist_items WHERE label = $1`, etiqueta)
	t.Cleanup(func() {
		pool.Exec(context.Background(), `DELETE FROM watchlist_items WHERE label = $1`, etiqueta)
	})

	if _, err := pool.Exec(ctx, `
		INSERT INTO watchlist_items (label, vendor, product, match_mode)
		VALUES ($1, 'acme', 'widget', 'exact')`, etiqueta); err != nil {
		t.Fatalf("insertar fila manual: %v", err)
	}

	aplicarMigracion(t, pool, "000006_scan_ingestion.up.sql")
	aplicarMigracion(t, pool, "000006_scan_ingestion.up.sql")

	var origin string
	var host *string
	if err := pool.QueryRow(ctx, `
		SELECT origin, host FROM watchlist_items WHERE label = $1`, etiqueta).
		Scan(&origin, &host); err != nil {
		t.Fatalf("leer fila manual: %v", err)
	}
	if origin != "manual" || host != nil {
		t.Fatalf("origin/host = %q/%v, quiero manual/NULL", origin, host)
	}

	for _, tabla := range []string{"scans", "scan_sources"} {
		var reg *string
		if err := pool.QueryRow(ctx, `SELECT to_regclass('public.' || $1)::text`, tabla).
			Scan(&reg); err != nil {
			t.Fatalf("comprobar tabla %s: %v", tabla, err)
		}
		if reg == nil {
			t.Fatalf("la tabla %s no existe", tabla)
		}
	}
	for _, columna := range []string{"origin", "host"} {
		var existe bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = 'public' AND table_name = 'watchlist_items'
				  AND column_name = $1)`, columna).Scan(&existe); err != nil {
			t.Fatalf("comprobar columna %s: %v", columna, err)
		}
		if !existe {
			t.Fatalf("falta la columna watchlist_items.%s", columna)
		}
	}
}
