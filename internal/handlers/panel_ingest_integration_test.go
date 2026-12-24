//go:build integration

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	ingestpostgres "github.com/fabian/skad/internal/ingest/postgres"
)

func TestIntegracionPanelHallazgosV3(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	const host = "it-panel-v3"

	limpiar := func() {
		pool.Exec(context.Background(), `DELETE FROM watchlist_items WHERE host = $1`, host)
		pool.Exec(context.Background(), `DELETE FROM scans WHERE host = $1`, host)
	}
	limpiar()
	t.Cleanup(limpiar)

	store := ingestpostgres.New(pool)
	scanned := time.Now().UTC().Truncate(time.Second)
	v3 := ingest.Payload{
		ContractVersion: 3,
		Host:            host,
		AgentID:         "agent-" + host,
		ScannedAt:       scanned,
		Services: []ingest.Service{{
			Name: "apache2", Kind: "systemd", Version: "2.4.62-1",
			Product: "apache2",
			CPE:     &ingest.CPE{Vendor: "itvendor2099", Product: "itprod2099"},
		}},
		Findings: []ingest.Finding{{
			Key: "cve:CVE-2099-9999:apache2", CVEID: "CVE-2099-9999",
			Service: "apache2", Version: "2.4.62-1~deb13u1",
			FixedVersion: "2.4.66-1~deb13u1", Severity: "CRÍTICA",
			Evidence: "escucha en 0.0.0.0:80", Source: "osv",
		}},
	}
	if _, err := store.IngestScan(ctx, v3); err != nil {
		t.Fatalf("ingesta v3: %v", err)
	}

	panel := NewPanelHandler(store, nil, time.UTC, nil, 0)
	detalle := requestMaquina(panel, host)
	if detalle.Code != http.StatusOK {
		t.Fatalf("detalle v3 status = %d: %s", detalle.Code, detalle.Body.String())
	}
	cuerpo := detalle.Body.String()
	for _, texto := range []string{
		"Hallazgos de la máquina", "CVE-2099-9999", "2.4.62-1~deb13u1",
		"2.4.66-1~deb13u1", "Crítica", "escucha en 0.0.0.0:80",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en detalle v3: %s", texto, cuerpo)
		}
	}
	listado := httptest.NewRecorder()
	panel.Maquinas(listado, httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	if !strings.Contains(listado.Body.String(), "1 hallazgo · 1 crítica · 0 altas") {
		t.Fatalf("listado v3 sin conteo: %s", listado.Body.String())
	}

	v2 := ingest.Payload{
		ContractVersion: 2,
		Host:            host,
		AgentID:         "agent-" + host,
		ScannedAt:       scanned.Add(time.Minute),
		Services:        v3.Services,
	}
	if _, err := store.IngestScan(ctx, v2); err != nil {
		t.Fatalf("ingesta v2: %v", err)
	}
	detalleV2 := requestMaquina(panel, host)
	if detalleV2.Code != http.StatusOK {
		t.Fatalf("detalle v2 status = %d: %s", detalleV2.Code, detalleV2.Body.String())
	}
	cuerpoV2 := detalleV2.Body.String()
	if strings.Contains(cuerpoV2, "CVE-2099-9999") {
		t.Fatalf("v2 conservó hallazgos viejos: %s", cuerpoV2)
	}
	if !strings.Contains(cuerpoV2, "No hay CVEs que coincidan con esta máquina.") {
		t.Fatalf("v2 no volvió al fallback: %s", cuerpoV2)
	}
	listadoV2 := httptest.NewRecorder()
	panel.Maquinas(listadoV2, httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	if !strings.Contains(listadoV2.Body.String(), "0 CVEs · 0 críticas · 0 altas") {
		t.Fatalf("listado v2 sin conteo de fallback: %s", listadoV2.Body.String())
	}
}
