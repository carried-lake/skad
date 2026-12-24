//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/triage"
)

func hora(dia, h int) time.Time {
	return time.Date(2026, 12, dia, h, 0, 0, 0, time.UTC)
}

func TestIngestScanReemplaza(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-reemplaza")
	store := New(pool)

	primero, err := store.IngestScan(ctx, scanPayload("it-reemplaza", hora(6, 12),
		servicio("nginx", "nginx", "nginx"),
		servicio("apache2", "apache", "http_server")))
	if err != nil {
		t.Fatalf("primer IngestScan: %v", err)
	}
	if primero.Services != 2 || primero.Mapped != 2 || primero.Unmapped != 0 ||
		primero.Replaced != 2 {
		t.Fatalf("resultado = %+v", primero)
	}
	if total := contarItemsHost(t, pool, "it-reemplaza"); total != 2 {
		t.Fatalf("items = %d, quiero 2", total)
	}

	segundo, err := store.IngestScan(ctx, scanPayload("it-reemplaza", hora(6, 13),
		servicio("nginx", "nginx", "nginx")))
	if err != nil {
		t.Fatalf("segundo IngestScan: %v", err)
	}
	if segundo.Replaced != 1 {
		t.Fatalf("reemplazadas = %d, quiero 1", segundo.Replaced)
	}
	if total := contarItemsHost(t, pool, "it-reemplaza"); total != 1 {
		t.Fatalf("items tras reemplazo = %d, quiero 1", total)
	}

	var label, vendor, product string
	if err := pool.QueryRow(ctx, `
		SELECT label, vendor, product FROM watchlist_items
		WHERE origin = 'scan' AND host = 'it-reemplaza' AND deleted_at IS NULL`).
		Scan(&label, &vendor, &product); err != nil {
		t.Fatalf("leer item: %v", err)
	}
	if label != "it-reemplaza/nginx" || vendor != "nginx" || product != "nginx" {
		t.Fatalf("item = %q/%q/%q", label, vendor, product)
	}
	if total := contarEscaneosHost(t, pool, "it-reemplaza"); total != 2 {
		t.Fatalf("escaneos = %d, quiero 2 en el historial", total)
	}
}

func TestIngestScanConservaOtrosHosts(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-host-a")
	prepararHost(t, pool, "it-host-b")
	store := New(pool)

	if _, err := store.IngestScan(ctx, scanPayload("it-host-a", hora(6, 12),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("ingesta host a: %v", err)
	}
	if _, err := store.IngestScan(ctx, scanPayload("it-host-b", hora(6, 12),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("ingesta host b: %v", err)
	}
	if _, err := store.IngestScan(ctx, scanPayload("it-host-a", hora(6, 13),
		servicio("apache2", "apache", "http_server"))); err != nil {
		t.Fatalf("reingesta host a: %v", err)
	}

	if total := contarItemsHost(t, pool, "it-host-a"); total != 1 {
		t.Fatalf("items host a = %d, quiero 1", total)
	}
	if total := contarItemsHost(t, pool, "it-host-b"); total != 1 {
		t.Fatalf("items host b = %d, quiero 1", total)
	}

	var label string
	if err := pool.QueryRow(ctx, `
		SELECT label FROM watchlist_items WHERE host = 'it-host-b'`).Scan(&label); err != nil {
		t.Fatalf("leer host b: %v", err)
	}
	if label != "it-host-b/nginx" {
		t.Fatalf("label host b = %q", label)
	}
}

func TestIngestScanV3GuardaHallazgos(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-findings-guarda")
	store := New(pool)

	payload := scanPayload("it-findings-guarda", hora(6, 12),
		servicio("apache2", "apache", "http_server"))
	payload.Findings = []ingest.Finding{{
		Key: "cve:CVE-2026-0001:apache2", CVEID: "CVE-2026-0001",
		Service: "apache2", Version: "2.4.62-1~deb13u1",
		FixedVersion: "2.4.66-1~deb13u1", Severity: "ALTA",
		Evidence: "escucha en 0.0.0.0:80", Source: "osv",
	}}
	if _, err := store.IngestScan(ctx, payload); err != nil {
		t.Fatalf("IngestScan: %v", err)
	}
	if total := contarHallazgosHost(t, pool, "it-findings-guarda"); total != 1 {
		t.Fatalf("hallazgos = %d, quiero 1", total)
	}
	var key, cve, service, version, fixed, severity, evidence, source string
	if err := pool.QueryRow(ctx, `
		SELECT key, cve_id, service, version, fixed_version, severity, evidence, source
		FROM findings WHERE host = 'it-findings-guarda'`).Scan(
		&key, &cve, &service, &version, &fixed, &severity, &evidence, &source); err != nil {
		t.Fatalf("leer finding: %v", err)
	}
	if key != "cve:CVE-2026-0001:apache2" || cve != "CVE-2026-0001" ||
		service != "apache2" || version != "2.4.62-1~deb13u1" ||
		fixed != "2.4.66-1~deb13u1" || severity != "ALTA" ||
		evidence != "escucha en 0.0.0.0:80" || source != "osv" {
		t.Fatalf("finding = %q/%q/%q/%q/%q/%q/%q/%q",
			key, cve, service, version, fixed, severity, evidence, source)
	}
	var payloadVersion string
	if err := pool.QueryRow(ctx, `
		SELECT payload->'findings'->0->>'version' FROM scans
		WHERE host = 'it-findings-guarda'
		ORDER BY scanned_at DESC, id DESC LIMIT 1`).Scan(&payloadVersion); err != nil {
		t.Fatalf("leer payload findings: %v", err)
	}
	if payloadVersion != "2.4.62-1~deb13u1" {
		t.Fatalf("payload findings version = %q", payloadVersion)
	}
}

func TestIngestScanV3ReemplazaHallazgosHost(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-findings-reemplaza")
	store := New(pool)

	primero := scanPayload("it-findings-reemplaza", hora(6, 12),
		servicio("apache2", "apache", "http_server"))
	primero.Findings = []ingest.Finding{
		{Key: "k1", CVEID: "CVE-1", Service: "apache2", Version: "1", Severity: "ALTA", Evidence: "e1"},
		{Key: "k2", CVEID: "CVE-2", Service: "apache2", Version: "1", Severity: "MEDIA", Evidence: "e2"},
	}
	if _, err := store.IngestScan(ctx, primero); err != nil {
		t.Fatalf("primera ingesta: %v", err)
	}
	segundo := scanPayload("it-findings-reemplaza", hora(6, 13),
		servicio("apache2", "apache", "http_server"))
	segundo.Findings = []ingest.Finding{{
		Key: "k3", CVEID: "CVE-3", Service: "apache2", Version: "2",
		Severity: "CRÍTICA", Evidence: "e3",
	}}
	if _, err := store.IngestScan(ctx, segundo); err != nil {
		t.Fatalf("segunda ingesta: %v", err)
	}
	if total := contarHallazgosHost(t, pool, "it-findings-reemplaza"); total != 1 {
		t.Fatalf("hallazgos = %d, quiero 1", total)
	}
	var key string
	if err := pool.QueryRow(ctx, `
		SELECT key FROM findings WHERE host = 'it-findings-reemplaza'`).Scan(&key); err != nil {
		t.Fatalf("leer hallazgo: %v", err)
	}
	if key != "k3" {
		t.Fatalf("key = %q, quiero k3", key)
	}
}

func TestIngestScanV3ConservaOtrosHosts(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-findings-a")
	prepararHost(t, pool, "it-findings-b")
	store := New(pool)

	for _, host := range []string{"it-findings-a", "it-findings-b"} {
		payload := scanPayload(host, hora(6, 12), servicio("nginx", "nginx", "nginx"))
		payload.Findings = []ingest.Finding{{
			Key: "cve:CVE-1:nginx", CVEID: "CVE-1", Service: "nginx",
			Version: "1.0", Severity: "ALTA", Evidence: "e",
		}}
		if _, err := store.IngestScan(ctx, payload); err != nil {
			t.Fatalf("ingesta %s: %v", host, err)
		}
	}
	if contarHallazgosHost(t, pool, "it-findings-a") != 1 ||
		contarHallazgosHost(t, pool, "it-findings-b") != 1 {
		t.Fatal("cada host debe conservar su hallazgo")
	}
	payload := scanPayload("it-findings-a", hora(6, 13), servicio("nginx", "nginx", "nginx"))
	payload.Findings = []ingest.Finding{}
	if _, err := store.IngestScan(ctx, payload); err != nil {
		t.Fatalf("limpiar host a: %v", err)
	}
	if contarHallazgosHost(t, pool, "it-findings-a") != 0 {
		t.Fatal("host a debía quedar sin hallazgos")
	}
	if contarHallazgosHost(t, pool, "it-findings-b") != 1 {
		t.Fatal("host b no debía perder su hallazgo")
	}
}

func TestIngestScanV2LimpiaHallazgos(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-findings-v2")
	store := New(pool)

	v3 := scanPayload("it-findings-v2", hora(6, 12), servicio("nginx", "nginx", "nginx"))
	v3.Findings = []ingest.Finding{{
		Key: "k", CVEID: "CVE-1", Service: "nginx", Version: "1",
		Severity: "ALTA", Evidence: "e",
	}}
	if _, err := store.IngestScan(ctx, v3); err != nil {
		t.Fatalf("ingesta v3: %v", err)
	}
	v2 := scanPayload("it-findings-v2", hora(6, 13), servicio("nginx", "nginx", "nginx"))
	v2.ContractVersion = 2
	v2.Findings = nil
	if _, err := store.IngestScan(ctx, v2); err != nil {
		t.Fatalf("ingesta v2: %v", err)
	}
	if total := contarHallazgosHost(t, pool, "it-findings-v2"); total != 0 {
		t.Fatalf("hallazgos tras v2 = %d, quiero 0", total)
	}
}

func TestIngestScanV3RollbackConservaHallazgos(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-findings-rollback")
	prepararHost(t, pool, "it-findings-viejo")
	store := New(pool)

	primero := scanPayload("it-findings-rollback", hora(6, 12),
		servicio("nginx", "nginx", "nginx"))
	primero.Findings = []ingest.Finding{{
		Key: "k1", CVEID: "CVE-1", Service: "nginx", Version: "1",
		Severity: "ALTA", Evidence: "e",
	}}
	if _, err := store.IngestScan(ctx, primero); err != nil {
		t.Fatalf("ingesta inicial: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE watchlist_items SET host = 'it-findings-viejo'
		WHERE host = 'it-findings-rollback'`); err != nil {
		t.Fatalf("mover item: %v", err)
	}
	segundo := scanPayload("it-findings-rollback", hora(6, 13),
		servicio("nginx", "nginx", "nginx"))
	segundo.Findings = []ingest.Finding{{
		Key: "k2", CVEID: "CVE-2", Service: "nginx", Version: "2",
		Severity: "CRÍTICA", Evidence: "e2",
	}}
	if _, err := store.IngestScan(ctx, segundo); err == nil {
		t.Fatal("la ingesta debía fallar por la etiqueta ocupada")
	}
	if total := contarHallazgosHost(t, pool, "it-findings-rollback"); total != 1 {
		t.Fatalf("hallazgos tras rollback = %d, quiero 1", total)
	}
	var key string
	if err := pool.QueryRow(ctx, `
		SELECT key FROM findings WHERE host = 'it-findings-rollback'`).Scan(&key); err != nil {
		t.Fatalf("leer hallazgo: %v", err)
	}
	if key != "k1" {
		t.Fatalf("key tras rollback = %q, quiero k1", key)
	}
}

func TestIngestScanV3ReingestaNoDuplica(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-findings-reingesta")
	store := New(pool)

	payload := scanPayload("it-findings-reingesta", hora(6, 12),
		servicio("nginx", "nginx", "nginx"))
	payload.Findings = []ingest.Finding{{
		Key: "k", CVEID: "CVE-1", Service: "nginx", Version: "1",
		Severity: "ALTA", Evidence: "e",
	}}
	for i := 0; i < 2; i++ {
		if _, err := store.IngestScan(ctx, payload); err != nil {
			t.Fatalf("ingesta %d: %v", i, err)
		}
	}
	if total := contarHallazgosHost(t, pool, "it-findings-reingesta"); total != 1 {
		t.Fatalf("hallazgos = %d, quiero 1", total)
	}
}

func TestIngestScanRollback(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-rollback")
	prepararHost(t, pool, "it-rollback-viejo")
	store := New(pool)

	if _, err := store.IngestScan(ctx, scanPayload("it-rollback", hora(6, 12),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("ingesta inicial: %v", err)
	}
	// Deja la etiqueta ocupada por otro host para forzar el fallo del insert.
	if _, err := pool.Exec(ctx, `
		UPDATE watchlist_items SET host = 'it-rollback-viejo'
		WHERE host = 'it-rollback'`); err != nil {
		t.Fatalf("mover item: %v", err)
	}
	escaneosAntes := contarEscaneosHost(t, pool, "it-rollback")

	if _, err := store.IngestScan(ctx, scanPayload("it-rollback", hora(6, 13),
		servicio("nginx", "nginx", "nginx"))); err == nil {
		t.Fatal("la ingesta debía fallar por la etiqueta ocupada")
	}

	if total := contarEscaneosHost(t, pool, "it-rollback"); total != escaneosAntes {
		t.Fatalf("escaneos = %d, quiero %d (rollback)", total, escaneosAntes)
	}
	if total := contarItemsHost(t, pool, "it-rollback-viejo"); total != 1 {
		t.Fatalf("item previo = %d, quiero 1 (rollback)", total)
	}
}

func TestIngestScanV3EnriquecidoExposicionYTriage(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-enriquecido")
	store := New(pool)

	epss := 0.91
	percentile := 0.98
	updated := hora(6, 17)
	payload := scanPayload("it-enriquecido", hora(6, 12),
		servicio("apache2", "apache", "http_server"))
	payload.Findings = []ingest.Finding{
		{
			Key: "cve:CVE-2026-0001:apache2", Kind: "cve", CVEID: "CVE-2026-0001",
			Service: "apache2", Version: "2.4.62-1", FixedVersion: "2.4.66-1",
			Severity: "ALTA", Evidence: "escucha en 0.0.0.0:80", Source: "osv",
			Priority: "actuar", Exposed: true, KEV: true, KEVDateAdded: "2026-01-15",
			EPSS: &epss, EPSSPercentile: &percentile,
		},
		{
			Key: "exposure:telnet:tcp/23", Kind: "telnet",
			Service: "tcp/23", Severity: "media",
			Evidence: "ss: 0.0.0.0:23 (todas)", Priority: "revisar",
		},
	}
	entries := []triage.Entry{
		{Key: "cve:CVE-2026-0001:apache2", State: triage.Mitigado, Note: "parche", UpdatedAt: updated},
		{Key: "exposure:telnet:tcp/23", State: triage.RiesgoAceptado, Note: "red interna", UpdatedAt: updated},
	}
	payload.Triage = &entries
	if _, err := store.IngestScan(ctx, payload); err != nil {
		t.Fatalf("IngestScan: %v", err)
	}

	var kind, priority, kevAdded string
	var exposed, kev bool
	var epssDB, percentileDB float64
	if err := pool.QueryRow(ctx, `
		SELECT kind, priority, exposed, kev, kev_added, epss, epss_percentile
		FROM findings WHERE host = 'it-enriquecido' AND key = 'cve:CVE-2026-0001:apache2'`).
		Scan(&kind, &priority, &exposed, &kev, &kevAdded, &epssDB, &percentileDB); err != nil {
		t.Fatalf("leer CVE: %v", err)
	}
	if kind != "cve" || priority != "actuar" || !exposed || !kev ||
		kevAdded != "2026-01-15" || epssDB != 0.91 || percentileDB != 0.98 {
		t.Fatalf("CVE enriquecida = %q/%q/%v/%v/%q/%v/%v",
			kind, priority, exposed, kev, kevAdded, epssDB, percentileDB)
	}
	var cveNull, versionNull *string
	if err := pool.QueryRow(ctx, `
		SELECT cve_id, version, kind, priority FROM findings
		WHERE host = 'it-enriquecido' AND key = 'exposure:telnet:tcp/23'`).
		Scan(&cveNull, &versionNull, &kind, &priority); err != nil {
		t.Fatalf("leer exposición: %v", err)
	}
	if cveNull != nil || versionNull != nil || kind != "telnet" || priority != "revisar" {
		t.Fatalf("exposición = %v/%v/%q/%q", cveNull, versionNull, kind, priority)
	}

	triageHost, err := store.TriageHost(ctx, "it-enriquecido")
	if err != nil {
		t.Fatalf("TriageHost: %v", err)
	}
	if len(triageHost) != 2 ||
		triageHost["cve:CVE-2026-0001:apache2"].State != triage.Mitigado ||
		triageHost["cve:CVE-2026-0001:apache2"].Note != "parche" ||
		triageHost["exposure:telnet:tcp/23"].State != triage.RiesgoAceptado {
		t.Fatalf("triage = %+v", triageHost)
	}

	// Un snapshot vacío limpia solo este host.
	vacio := []triage.Entry{}
	segundo := scanPayload("it-enriquecido", hora(6, 13),
		servicio("apache2", "apache", "http_server"))
	segundo.Findings = []ingest.Finding{}
	segundo.Triage = &vacio
	if _, err := store.IngestScan(ctx, segundo); err != nil {
		t.Fatalf("segunda ingesta: %v", err)
	}
	triageHost, err = store.TriageHost(ctx, "it-enriquecido")
	if err != nil || len(triageHost) != 0 {
		t.Fatalf("triage tras snapshot vacío = %+v, err = %v", triageHost, err)
	}

	// Sin campo triage se conserva lo existente.
	tercero := scanPayload("it-enriquecido", hora(6, 14),
		servicio("apache2", "apache", "http_server"))
	tercero.Findings = []ingest.Finding{}
	tercero.Triage = &entries
	if _, err := store.IngestScan(ctx, tercero); err != nil {
		t.Fatalf("tercera ingesta: %v", err)
	}
	cuarto := scanPayload("it-enriquecido", hora(6, 15),
		servicio("apache2", "apache", "http_server"))
	cuarto.Findings = []ingest.Finding{}
	if _, err := store.IngestScan(ctx, cuarto); err != nil {
		t.Fatalf("cuarta ingesta: %v", err)
	}
	triageHost, err = store.TriageHost(ctx, "it-enriquecido")
	if err != nil || len(triageHost) != 2 {
		t.Fatalf("triage sin campo debía conservarse: %+v, err = %v", triageHost, err)
	}
}

func TestTriageMismaClavePorHost(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-triage-a")
	prepararHost(t, pool, "it-triage-b")
	store := New(pool)

	for i, host := range []string{"it-triage-a", "it-triage-b"} {
		payload := scanPayload(host, hora(6, 12+1+i),
			servicio("nginx", "nginx", "nginx"))
		payload.Findings = []ingest.Finding{}
		estado := triage.Mitigado
		nota := "host a"
		if i == 1 {
			estado = triage.RiesgoAceptado
			nota = "host b"
		}
		entradas := []triage.Entry{{
			Key: "exposure:telnet:tcp/23", State: estado, Note: nota, UpdatedAt: hora(6, 17),
		}}
		payload.Triage = &entradas
		if _, err := store.IngestScan(ctx, payload); err != nil {
			t.Fatalf("ingesta %s: %v", host, err)
		}
	}
	a, err := store.TriageHost(ctx, "it-triage-a")
	if err != nil {
		t.Fatalf("TriageHost a: %v", err)
	}
	b, err := store.TriageHost(ctx, "it-triage-b")
	if err != nil {
		t.Fatalf("TriageHost b: %v", err)
	}
	if a["exposure:telnet:tcp/23"].State != triage.Mitigado ||
		a["exposure:telnet:tcp/23"].Note != "host a" ||
		b["exposure:telnet:tcp/23"].State != triage.RiesgoAceptado ||
		b["exposure:telnet:tcp/23"].Note != "host b" {
		t.Fatalf("triage por host = a:%+v b:%+v", a, b)
	}
}
