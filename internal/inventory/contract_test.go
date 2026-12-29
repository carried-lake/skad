package inventory

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestOutputContratoEscaneo(t *testing.T) {
	scanned := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	bundle, err := Load(context.Background(), Options{
		MappingPath: "../../demo/mapping.json",
		CatalogPath: "../../demo/catalog.json",
		FixturePath: "../../demo/host-fixtures.json",
		Fixtures:    true,
		Host:        "ci-web-01",
		AgentID:     "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		ScannedAt:   scanned,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	raw, err := json.Marshal(bundle.Output())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var top struct {
		ContractVersion int       `json:"contract_version"`
		Host            string    `json:"host"`
		ScannedAt       time.Time `json:"scanned_at"`
		Services        []struct {
			Name string `json:"name"`
			CPE  *struct {
				Vendor  string `json:"vendor"`
				Product string `json:"product"`
			} `json:"cpe"`
		} `json:"services"`
	}
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if top.ContractVersion != 2 || top.Host != "ci-web-01" || !top.ScannedAt.Equal(scanned) {
		t.Fatalf("contrato = %d/%q/%v", top.ContractVersion, top.Host, top.ScannedAt)
	}
	if top.ScannedAt.Location() != time.UTC {
		t.Fatalf("scanned_at = %v, quiero UTC", top.ScannedAt)
	}

	var apacheCPE *string
	for _, service := range top.Services {
		if service.Name == "apache2" {
			if service.CPE == nil {
				t.Fatal("apache2 no expone cpe")
			}
			vendor := service.CPE.Vendor + "/" + service.CPE.Product
			apacheCPE = &vendor
		}
	}
	if apacheCPE == nil || *apacheCPE != "apache/http_server" {
		t.Fatalf("cpe apache2 = %v", apacheCPE)
	}
}

func TestContratoInventoryJSONV2(t *testing.T) {
	scanned := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	const agentID = "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e"
	bundle, err := Load(context.Background(), Options{
		MappingPath: "../../demo/mapping.json",
		CatalogPath: "../../demo/catalog.json",
		FixturePath: "../../demo/host-fixtures.json",
		Fixtures:    true,
		Host:        "ci-web-01",
		AgentID:     agentID,
		ScannedAt:   scanned,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	raw, err := json.Marshal(bundle.Output())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var top struct {
		ContractVersion int             `json:"contract_version"`
		Host            string          `json:"host"`
		AgentID         string          `json:"agent_id"`
		ScannedAt       time.Time       `json:"scanned_at"`
		Services        json.RawMessage `json:"services"`
		Windows         json.RawMessage `json:"windows"`
	}
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if top.ContractVersion != 2 || top.Host != "ci-web-01" ||
		top.AgentID != agentID || !top.ScannedAt.Equal(scanned) {
		t.Fatalf("contrato = %d/%q/%q/%v", top.ContractVersion, top.Host,
			top.AgentID, top.ScannedAt)
	}
	if len(top.Services) == 0 || string(top.Services) == "null" {
		t.Fatalf("services incompleto: %s", top.Services)
	}
	if len(top.Windows) != 0 {
		t.Fatalf("inventario no Windows no debe incluir windows: %s", top.Windows)
	}
}
