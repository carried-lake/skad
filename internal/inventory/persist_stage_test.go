package inventory

import (
	"context"
	"errors"
	"testing"

	"github.com/fabian/skad/internal/discovery"
)

func TestPersistScanGuardaConDiff(t *testing.T) {
	saver := &recordingSaver{}
	bundle := &Bundle{Inventory: &discovery.Inventory{Services: []discovery.Service{}}}

	persistScan(context.Background(), bundle, saver)

	if !bundle.Saved || bundle.ScanID != 1 {
		t.Fatalf("guardado = %v/%d", bundle.Saved, bundle.ScanID)
	}
	if bundle.Diff == nil || bundle.Diff.HasPrevious || bundle.Diff.Message != "sin escaneo anterior" {
		t.Fatalf("diff = %+v", bundle.Diff)
	}
	if len(saver.scans) != 1 {
		t.Fatalf("escaneos = %d", len(saver.scans))
	}
}

func TestPersistScanFalloAgregaWarning(t *testing.T) {
	bundle := &Bundle{Inventory: &discovery.Inventory{Services: []discovery.Service{}}}

	persistScan(context.Background(), bundle, failingSaver{err: errors.New("disco lleno")})

	if bundle.Saved || bundle.ScanID != 0 {
		t.Fatalf("guardado = %v/%d", bundle.Saved, bundle.ScanID)
	}
	requireWarning(t, bundle.Warnings, "no se pudo guardar el escaneo: inventory: guardar escaneo: disco lleno")
}

func TestPersistScanSinSaverNoHaceNada(t *testing.T) {
	bundle := &Bundle{Inventory: &discovery.Inventory{Services: []discovery.Service{}}}

	persistScan(context.Background(), bundle, nil)

	if bundle.Saved || bundle.Diff != nil || len(bundle.Warnings) != 0 {
		t.Fatalf("bundle mutado sin saver: %+v", bundle)
	}
}
