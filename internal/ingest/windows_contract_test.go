package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/discovery"
	"github.com/fabian/api-noticias-y-cves/internal/exposure"
	"github.com/fabian/api-noticias-y-cves/internal/inventory"
)

func TestContratoInventoryWindows(t *testing.T) {
	scanned := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	bundle, err := inventory.Load(context.Background(), inventory.Options{
		MappingPath:        "../../demo/mapping.json",
		WindowsFixturePath: "../../demo/windows-fixtures.json",
		MSRCFixturePath:    "../../demo/msrc-fixtures.json",
		Fixtures:           true,
		Distro:             discovery.DistroWindows,
		Exposure:           &exposure.Options{},
		Host:               "win-lab",
		ScannedAt:          scanned,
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
		t.Fatalf("Decode del Output Windows: %v", err)
	}
	if payload.ContractVersion != inventory.ContractVersion || payload.Host != "win-lab" ||
		!payload.ScannedAt.Equal(scanned) {
		t.Fatalf("contrato = %d/%q/%v", payload.ContractVersion, payload.Host, payload.ScannedAt)
	}

	kinds := make(map[string]string)
	for _, service := range payload.Services {
		kinds[service.Name] = service.Kind
	}
	if kinds["sshd"] != discovery.KindWindowsService {
		t.Fatalf("kind sshd = %q", kinds["sshd"])
	}
	if kinds["windows"] != discovery.KindWindowsHost {
		t.Fatalf("kind host = %q", kinds["windows"])
	}
}
