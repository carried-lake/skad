//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/watchlist"
)

func TestUltimosEscaneos(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-latest-a")
	prepararHost(t, pool, "it-latest-b")
	store := New(pool)

	if _, err := store.IngestScan(ctx, scanPayload("it-latest-a", hora(6, 12),
		servicio("nginx", "nginx", "nginx"),
		servicio("apache2", "apache", "http_server"))); err != nil {
		t.Fatalf("ingesta a 12: %v", err)
	}
	if _, err := store.IngestScan(ctx, scanPayload("it-latest-b", hora(6, 11),
		servicio("samba", "samba", "samba"))); err != nil {
		t.Fatalf("ingesta b: %v", err)
	}
	actualizado := scanPayload("it-latest-a", hora(6, 13),
		servicio("nginx", "nginx", "nginx"))
	actualizado.Distro = "debian"
	actualizado.OSName = "Ubuntu"
	actualizado.OSVersion = "24.04"
	actualizado.PackageBackend = "dpkg"
	actualizado.PackageSource = "os-release"
	if _, err := store.IngestScan(ctx, actualizado); err != nil {
		t.Fatalf("ingesta a 13: %v", err)
	}

	resumenes, err := store.UltimosEscaneos(ctx)
	if err != nil {
		t.Fatalf("UltimosEscaneos: %v", err)
	}
	porHost := make(map[string]ingest.ScanSummary)
	for _, resumen := range resumenes {
		porHost[resumen.Host] = resumen
	}
	a, ok := porHost["it-latest-a"]
	if !ok {
		t.Fatalf("falta it-latest-a en %+v", resumenes)
	}
	if !a.ScannedAt.Equal(hora(6, 13)) || a.Services != 1 || a.Mapped != 1 || a.Unmapped != 0 {
		t.Fatalf("resumen a = %+v", a)
	}
	if a.Distro != "debian" || a.OSName != "Ubuntu" || a.OSVersion != "24.04" ||
		a.PackageBackend != "dpkg" || a.PackageSource != "os-release" {
		t.Fatalf("SO de a = %+v", a)
	}
	b, ok := porHost["it-latest-b"]
	if !ok {
		t.Fatalf("falta it-latest-b en %+v", resumenes)
	}
	if !b.ScannedAt.Equal(hora(6, 11)) || b.Services != 1 {
		t.Fatalf("resumen b = %+v", b)
	}
	if b.Distro != "" || b.OSName != "" || b.OSVersion != "" || b.PackageBackend != "" {
		t.Fatalf("el escaneo antiguo sin SO no debe inventar metadatos: %+v", b)
	}

	items, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	for _, item := range items {
		if item.Label == "it-latest-a/nginx" {
			if item.Origin != "scan" || item.Host != "it-latest-a" {
				t.Fatalf("item de escaneo = %+v", item)
			}
			return
		}
	}
	t.Fatalf("no se listó it-latest-a/nginx: %+v", items)
}

func TestDetalleMaquina(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-detalle")
	store := New(pool)

	payload := scanPayload("it-detalle", hora(6, 12),
		ingest.Service{Name: "apache2", Kind: "systemd", Version: "2.4.66",
			Product: "apache", CPE: &ingest.CPE{Vendor: "apache", Product: "http_server"}},
		ingest.Service{Name: "cron", Kind: "systemd", Version: "3.0", Product: "cron"})
	payload.Distro = "debian"
	payload.OSName = "Ubuntu"
	payload.OSVersion = "24.04"
	payload.OSBuild = "build-1"
	payload.OSArchitecture = "amd64"
	payload.PackageBackend = "dpkg"
	payload.PackageSource = "os-release"
	payload.Sources = []ingest.Source{{Name: "osv", UpdatedAt: hora(6, 11)}}
	if _, err := store.IngestScan(ctx, payload); err != nil {
		t.Fatalf("IngestScan: %v", err)
	}

	detalle, err := store.DetalleMaquina(ctx, "it-detalle")
	if err != nil {
		t.Fatalf("DetalleMaquina: %v", err)
	}
	if detalle.Host != "it-detalle" || !detalle.ScannedAt.Equal(hora(6, 12)) ||
		detalle.OSName != "Ubuntu" || detalle.OSVersion != "24.04" ||
		detalle.OSBuild != "build-1" || detalle.OSArchitecture != "amd64" ||
		detalle.PackageBackend != "dpkg" || detalle.PackageSource != "os-release" {
		t.Fatalf("detalle = %+v", detalle.ScanSummary)
	}
	if len(detalle.Services) != 2 {
		t.Fatalf("servicios = %+v, quiero mapeado y sin CPE", detalle.Services)
	}
	if detalle.Services[0].Name != "apache2" || detalle.Services[0].Kind != "systemd" ||
		detalle.Services[0].Version != "2.4.66" || detalle.Services[0].Product != "apache" ||
		detalle.Services[0].CPE == nil || detalle.Services[0].CPE.Product != "http_server" {
		t.Fatalf("servicio mapeado = %+v", detalle.Services[0])
	}
	if detalle.Services[1].Name != "cron" || detalle.Services[1].CPE != nil {
		t.Fatalf("servicio sin CPE = %+v", detalle.Services[1])
	}

	if _, err := store.DetalleMaquina(ctx, "it-no-existe"); !errors.Is(err, ingest.ErrHostNoEncontrado) {
		t.Fatalf("host inexistente err = %v, quiero ErrHostNoEncontrado", err)
	}
}

func TestDetalleMaquinaEscaneoAntiguoSinSO(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-detalle-viejo")
	store := New(pool)

	if _, err := store.IngestScan(ctx, scanPayload("it-detalle-viejo", hora(6, 12),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("IngestScan: %v", err)
	}
	detalle, err := store.DetalleMaquina(ctx, "it-detalle-viejo")
	if err != nil {
		t.Fatalf("DetalleMaquina: %v", err)
	}
	if detalle.OSName != "" || detalle.OSVersion != "" || detalle.Distro != "" {
		t.Fatalf("SO inventado: %+v", detalle.ScanSummary)
	}
	if len(detalle.Services) != 1 || detalle.Services[0].Name != "nginx" {
		t.Fatalf("servicios = %+v", detalle.Services)
	}
}

func TestHallazgosHostIntegracion(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-hallazgos-a")
	prepararHost(t, pool, "it-hallazgos-b")
	store := New(pool)

	payload := scanPayload("it-hallazgos-a", hora(6, 12),
		servicio("apache2", "apache", "http_server"))
	payload.Findings = []ingest.Finding{
		{Key: "k2", CVEID: "CVE-2", Service: "apache2", Version: "2",
			FixedVersion: "2.1", Severity: "MEDIA", Evidence: "e2", Source: "osv"},
		{Key: "k1", CVEID: "CVE-1", Service: "apache2", Version: "1",
			Severity: "ALTA", Evidence: "e1"},
	}
	if _, err := store.IngestScan(ctx, payload); err != nil {
		t.Fatalf("IngestScan: %v", err)
	}
	got, err := store.HallazgosHost(ctx, "it-hallazgos-a")
	if err != nil {
		t.Fatalf("HallazgosHost: %v", err)
	}
	if len(got) != 2 || got[0].Key != "k1" || got[1].Key != "k2" {
		t.Fatalf("hallazgos = %+v", got)
	}
	if got[1].FixedVersion != "2.1" || got[1].Source != "osv" ||
		got[0].FixedVersion != "" || got[0].Source != "" {
		t.Fatalf("campos opcionales = %+v", got)
	}
	otros, err := store.HallazgosHost(ctx, "it-hallazgos-b")
	if err != nil || len(otros) != 0 {
		t.Fatalf("otro host = %+v, %v", otros, err)
	}
	vacio, err := store.HallazgosHost(ctx, "it-no-existe")
	if err != nil || len(vacio) != 0 {
		t.Fatalf("inexistente = %+v, %v", vacio, err)
	}
	payload.ContractVersion = 2
	payload.Findings = nil
	payload.ScannedAt = hora(6, 13)
	if _, err := store.IngestScan(ctx, payload); err != nil {
		t.Fatalf("ingesta v2: %v", err)
	}
	trasV2, err := store.HallazgosHost(ctx, "it-hallazgos-a")
	if err != nil || len(trasV2) != 0 {
		t.Fatalf("tras v2 = %+v, %v", trasV2, err)
	}
}

func TestFuentesHost(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-fuentes")
	store := New(pool)

	primero := scanPayload("it-fuentes", hora(6, 12), servicio("nginx", "nginx", "nginx"))
	primero.Sources = []ingest.Source{
		{Name: "osv", UpdatedAt: hora(6, 10)},
		{Name: "kev", UpdatedAt: hora(6, 9)},
	}
	if _, err := store.IngestScan(ctx, primero); err != nil {
		t.Fatalf("primera ingesta: %v", err)
	}

	segundo := scanPayload("it-fuentes", hora(6, 13), servicio("nginx", "nginx", "nginx"))
	segundo.Sources = []ingest.Source{{Name: "epss", UpdatedAt: hora(6, 11)}}
	if _, err := store.IngestScan(ctx, segundo); err != nil {
		t.Fatalf("segunda ingesta: %v", err)
	}

	fuentes, err := store.FuentesHost(ctx, "it-fuentes")
	if err != nil {
		t.Fatalf("FuentesHost: %v", err)
	}
	if len(fuentes) != 1 || fuentes[0].Name != "epss" ||
		!fuentes[0].UpdatedAt.Equal(hora(6, 11)) {
		t.Fatalf("fuentes = %+v, quiero solo las del último escaneo", fuentes)
	}

	vacias, err := store.FuentesHost(ctx, "it-sin-escaneos")
	if err != nil {
		t.Fatalf("FuentesHost vacío: %v", err)
	}
	if len(vacias) != 0 {
		t.Fatalf("fuentes = %+v, quiero ninguna", vacias)
	}
}

func TestDeleteScanItemRechazado(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-baja")
	store := New(pool)

	if _, err := store.IngestScan(ctx, scanPayload("it-baja", time.Now().UTC(),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("IngestScan: %v", err)
	}

	var id string
	if err := pool.QueryRow(ctx, `
		SELECT id::text FROM watchlist_items WHERE host = 'it-baja' AND deleted_at IS NULL`).Scan(&id); err != nil {
		t.Fatalf("leer id: %v", err)
	}
	if err := store.Delete(ctx, id); !errors.Is(err, ingest.ErrScanItemReadOnly) {
		t.Fatalf("err = %v, quiero ErrScanItemReadOnly", err)
	}
	if total := contarItemsHost(t, pool, "it-baja"); total != 1 {
		t.Fatalf("items = %d, quiero conservar el ítem", total)
	}

	manual, err := store.Create(ctx, watchlist.ItemInput{
		Label: "it-baja manual", Vendor: "acme", Product: "widget",
	})
	if err != nil {
		t.Fatalf("Create manual: %v", err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `DELETE FROM watchlist_items WHERE id = $1::uuid`, manual.ID)
	})
	if err := store.Delete(ctx, manual.ID); err != nil {
		t.Fatalf("Delete manual: %v", err)
	}
}

func TestUltimoContactoHost(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	prepararHost(t, pool, "it-lastseen")
	store := New(pool)

	if _, err := store.IngestScan(ctx, scanPayload("it-lastseen", hora(6, 12),
		servicio("nginx", "nginx", "nginx"))); err != nil {
		t.Fatalf("IngestScan: %v", err)
	}
	resumenes, err := store.UltimosEscaneos(ctx)
	if err != nil {
		t.Fatalf("UltimosEscaneos: %v", err)
	}
	var resumen ingest.ScanSummary
	for _, r := range resumenes {
		if r.Host == "it-lastseen" {
			resumen = r
			break
		}
	}
	if resumen.LastSeen.IsZero() {
		t.Fatalf("last_seen vacío en resumen: %+v", resumen)
	}
	if resumen.LastSeen.Before(resumen.ReceivedAt) {
		t.Fatalf("last_seen %v anterior a received_at %v", resumen.LastSeen, resumen.ReceivedAt)
	}

	if err := store.TouchHostSeen(ctx, "it-lastseen"); err != nil {
		t.Fatalf("TouchHostSeen inicial: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE host_status SET last_seen = received_at - interval '1 day'
		FROM scans s WHERE s.host = host_status.host AND s.host = 'it-lastseen'`); err != nil {
		t.Fatalf("preparar last_seen viejo: %v", err)
	}
	var antes time.Time
	if err := pool.QueryRow(ctx, `
		SELECT last_seen FROM host_status WHERE host = 'it-lastseen'`).Scan(&antes); err != nil {
		t.Fatalf("leer last_seen viejo: %v", err)
	}
	if err := store.TouchHostSeen(ctx, "it-lastseen"); err != nil {
		t.Fatalf("TouchHostSeen: %v", err)
	}
	detalle, err := store.DetalleMaquina(ctx, "it-lastseen")
	if err != nil {
		t.Fatalf("DetalleMaquina: %v", err)
	}
	if !detalle.LastSeen.After(antes) {
		t.Fatalf("last_seen no avanzó: antes=%v ahora=%v", antes, detalle.LastSeen)
	}
}
