//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"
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

func TestMigracionScanFindings(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-mig-findings")

	aplicarMigracion(t, pool, "000011_scan_findings.down.sql")
	aplicarMigracion(t, pool, "000011_scan_findings.up.sql")
	aplicarMigracion(t, pool, "000011_scan_findings.up.sql")
	aplicarMigracion(t, pool, "000012_panel_findings_triage_seen.up.sql")

	for _, columna := range []string{
		"id", "host", "scan_id", "key", "cve_id", "service", "version",
		"fixed_version", "severity", "evidence", "source",
	} {
		var existe bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = 'public' AND table_name = 'findings'
				  AND column_name = $1)`, columna).Scan(&existe); err != nil {
			t.Fatalf("comprobar columna findings.%s: %v", columna, err)
		}
		if !existe {
			t.Fatalf("falta la columna findings.%s", columna)
		}
	}

	var scanID int64
	if err := pool.QueryRow(ctx, `
		INSERT INTO scans (host, scanned_at, contract_version, services, mapped, unmapped, payload)
		VALUES ('it-mig-findings', now(), 3, 0, 0, 0, '{}'::jsonb)
		RETURNING id`).Scan(&scanID); err != nil {
		t.Fatalf("insertar scan: %v", err)
	}
	insertar := `
		INSERT INTO findings (host, scan_id, key, cve_id, service, version,
		                      fixed_version, severity, evidence, source)
		VALUES ('it-mig-findings', $1, 'k', 'CVE-1', 'apache2', '1.0', '1.1', 'ALTA', 'ev', 'osv')`
	if _, err := pool.Exec(ctx, insertar, scanID); err != nil {
		t.Fatalf("insertar finding: %v", err)
	}
	if _, err := pool.Exec(ctx, insertar, scanID); err == nil {
		t.Fatal("un hallazgo duplicado por host/key debía fallar")
	}
}

func TestMigracionScanIngestion(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)

	// Vuelve al esquema previo para probar una fila que ya existía.
	// findings depende de scans, así que se retira antes de bajar 000006.
	aplicarMigracion(t, pool, "000011_scan_findings.down.sql")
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
	aplicarMigracion(t, pool, "000011_scan_findings.up.sql")
	aplicarMigracion(t, pool, "000012_panel_findings_triage_seen.up.sql")
}

func TestMigracionPanelTriageLastSeen(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-mig-panel")

	aplicarMigracion(t, pool, "000012_panel_findings_triage_seen.down.sql")

	var scanID int64
	if err := pool.QueryRow(ctx, `
		INSERT INTO scans (host, scanned_at, received_at, contract_version, services, mapped, unmapped, payload)
		VALUES ('it-mig-panel', '2026-12-06T12:00:00Z', '2026-12-06T12:05:00Z', 3, 0, 0, 0, '{}'::jsonb)
		RETURNING id`).Scan(&scanID); err != nil {
		t.Fatalf("insertar scan: %v", err)
	}
	aplicarMigracion(t, pool, "000012_panel_findings_triage_seen.up.sql")
	aplicarMigracion(t, pool, "000012_panel_findings_triage_seen.up.sql")

	for _, columna := range []struct {
		name     string
		nullable string
	}{
		{"kind", "NO"}, {"priority", "NO"}, {"exposed", "NO"}, {"kev", "NO"},
		{"kev_added", "NO"}, {"epss", "YES"}, {"epss_percentile", "YES"},
		{"cve_id", "YES"}, {"version", "YES"},
	} {
		var nullable string
		if err := pool.QueryRow(ctx, `
			SELECT is_nullable FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'findings'
			  AND column_name = $1`, columna.name).Scan(&nullable); err != nil {
			t.Fatalf("comprobar columna findings.%s: %v", columna.name, err)
		}
		if nullable != columna.nullable {
			t.Fatalf("findings.%s nullable = %q, quiero %q", columna.name, nullable, columna.nullable)
		}
	}

	for _, tabla := range []string{"triage_states", "host_status"} {
		var reg *string
		if err := pool.QueryRow(ctx, `SELECT to_regclass('public.' || $1)::text`, tabla).
			Scan(&reg); err != nil {
			t.Fatalf("comprobar tabla %s: %v", tabla, err)
		}
		if reg == nil {
			t.Fatalf("la tabla %s no existe", tabla)
		}
	}

	var lastSeen time.Time
	if err := pool.QueryRow(ctx, `
		SELECT last_seen FROM host_status WHERE host = 'it-mig-panel'`).Scan(&lastSeen); err != nil {
		t.Fatalf("leer host_status: %v", err)
	}
	if !lastSeen.Equal(time.Date(2026, 12, 6, 12, 5, 0, 0, time.UTC)) {
		t.Fatalf("last_seen = %v, quiero received_at del scan", lastSeen)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE host_status SET last_seen = '2026-12-07T00:00:00Z'
		WHERE host = 'it-mig-panel'`); err != nil {
		t.Fatalf("actualizar host_status: %v", err)
	}
	aplicarMigracion(t, pool, "000012_panel_findings_triage_seen.up.sql")
	if err := pool.QueryRow(ctx, `
		SELECT last_seen FROM host_status WHERE host = 'it-mig-panel'`).Scan(&lastSeen); err != nil {
		t.Fatalf("releer host_status: %v", err)
	}
	if !lastSeen.Equal(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("re-aplicar backfill retrocedió last_seen a %v", lastSeen)
	}

	if _, err := pool.Exec(ctx, `
		INSERT INTO findings (host, scan_id, key, kind, cve_id, service, version, severity, evidence)
		VALUES ('it-mig-panel', $1, 'exposure:telnet:tcp/23', 'telnet', NULL, 'tcp/23', NULL, 'media', 'ev')`,
		scanID); err != nil {
		t.Fatalf("insertar exposición: %v", err)
	}
	aplicarMigracion(t, pool, "000012_panel_findings_triage_seen.down.sql")
	if contarHallazgosHost(t, pool, "it-mig-panel") != 0 {
		t.Fatal("el down debía quitar las filas de exposición")
	}
	for _, tabla := range []string{"triage_states", "host_status"} {
		var reg *string
		if err := pool.QueryRow(ctx, `SELECT to_regclass('public.' || $1)::text`, tabla).
			Scan(&reg); err != nil {
			t.Fatalf("comprobar %s tras down: %v", tabla, err)
		}
		if reg != nil {
			t.Fatalf("la tabla %s debía desaparecer tras down", tabla)
		}
	}
	aplicarMigracion(t, pool, "000012_panel_findings_triage_seen.up.sql")
}
