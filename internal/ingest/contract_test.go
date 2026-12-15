package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/fabian/skad/internal/inventory"
)

func TestContratoInventoryJSON(t *testing.T) {
	scanned := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	const agentID = "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e"
	bundle, err := inventory.Load(context.Background(), inventory.Options{
		MappingPath: "../../demo/mapping.json",
		CatalogPath: "../../demo/catalog.json",
		FixturePath: "../../demo/host-fixtures.json",
		Fixtures:    true,
		Host:        "ci-web-01",
		AgentID:     agentID,
		ScannedAt:   scanned,
	})
	if err != nil {
		t.Fatalf("inventory.Load: %v", err)
	}
	defer bundle.Close()

	raw, err := json.Marshal(bundle.Output())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	payload, err := Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("Decode del Output real: %v", err)
	}
	if payload.ContractVersion != inventory.ContractVersion || payload.Host != "ci-web-01" ||
		payload.AgentID != agentID || !payload.ScannedAt.Equal(scanned) {
		t.Fatalf("contrato = %d/%q/%q/%v", payload.ContractVersion, payload.Host,
			payload.AgentID, payload.ScannedAt)
	}

	encontrados := 0
	for _, service := range payload.Services {
		if service.Name == "apache2" {
			encontrados++
			if service.CPE == nil || service.CPE.Vendor != "apache" ||
				service.CPE.Product != "http_server" {
				t.Fatalf("cpe apache2 = %+v", service.CPE)
			}
		}
	}
	if encontrados != 1 {
		t.Fatalf("apache2 apareció %d veces en %+v", encontrados, payload.Services)
	}
}
