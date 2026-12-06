package ingest

import (
	"strings"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/watchlist"
)

func payloadDemo(services ...Service) Payload {
	return Payload{
		ContractVersion: ContractVersion,
		Host:            "ci-web-01",
		ScannedAt:       time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC),
		Services:        services,
	}
}

func TestDerivarItems(t *testing.T) {
	derivacion := Derive(payloadDemo(
		Service{Name: "apache2", CPE: &CPE{Vendor: "apache", Product: "http_server"}},
		Service{Name: "sin-cpe"},
	))

	if derivacion.Services != 2 || derivacion.Mapped != 1 || derivacion.Unmapped != 1 {
		t.Fatalf("conteos = %d/%d/%d", derivacion.Services, derivacion.Mapped, derivacion.Unmapped)
	}
	if len(derivacion.Items) != 1 {
		t.Fatalf("items = %+v", derivacion.Items)
	}
	item := derivacion.Items[0]
	if item.Label != "ci-web-01/apache2" || item.Mode != watchlist.ModoExact ||
		item.Host != "ci-web-01" || item.Vendor != "apache" || item.Product != "http_server" {
		t.Fatalf("item = %+v", item)
	}
}

func TestServicioSinCPE(t *testing.T) {
	derivacion := Derive(payloadDemo(Service{Name: "cron"}))

	if len(derivacion.Items) != 0 {
		t.Fatalf("items = %+v, quiero ninguno", derivacion.Items)
	}
	if derivacion.Mapped != 0 || derivacion.Unmapped != 1 {
		t.Fatalf("mapeados/sin mapear = %d/%d", derivacion.Mapped, derivacion.Unmapped)
	}
}

func TestEtiquetaDuplicada(t *testing.T) {
	cpe := &CPE{Vendor: "nginx", Product: "nginx"}
	derivacion := Derive(payloadDemo(
		Service{Name: "nginx", CPE: cpe},
		Service{Name: "Nginx", CPE: cpe},
	))

	if len(derivacion.Items) != 1 || derivacion.Mapped != 2 {
		t.Fatalf("items/mapeados = %d/%d, quiero 1/2", len(derivacion.Items), derivacion.Mapped)
	}
	if len(derivacion.Warnings) != 1 ||
		!strings.Contains(derivacion.Warnings[0], "duplicado") ||
		!strings.Contains(derivacion.Warnings[0], "ci-web-01/nginx") {
		t.Fatalf("warnings = %v", derivacion.Warnings)
	}
}
