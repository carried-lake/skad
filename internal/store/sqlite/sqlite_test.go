package sqlite_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/store"
	"github.com/fabian/api-noticias-y-cves/internal/store/sqlite"
)

func openTestStore(t *testing.T) *sqlite.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scans.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s
}

func TestSaveScanYLatestScan(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	scannedAt := time.Date(2026, 12, 4, 10, 30, 0, 0, time.UTC)
	inventory := json.RawMessage(`{"snapshot":"2026-12-03","services":[]}`)
	wantFindings := []store.Finding{
		{
			Key:       "CVE-2026-0001",
			Kind:      store.FindingCVE,
			Severity:  "ALTA",
			Priority:  "actuar",
			Exploited: true,
			Service:   "apache2",
			Evidence:  "KEV 2026-12-01",
		},
		{
			Key:      "telnet-23",
			Kind:     store.FindingExposure,
			Severity: "ALTA",
			Priority: "actuar",
			Service:  "telnetd",
			Evidence: "escucha en 0.0.0.0:23",
		},
	}
	wantSources := []store.Source{
		{Name: "trivy", UpdatedAt: scannedAt.Add(-2 * time.Hour)},
		{Name: "kev", UpdatedAt: scannedAt.Add(-time.Hour)},
	}

	id, err := s.SaveScan(ctx, store.Scan{
		ScannedAt: scannedAt,
		Inventory: inventory,
		Findings:  wantFindings,
		Sources:   wantSources,
	})
	if err != nil {
		t.Fatalf("SaveScan: %v", err)
	}
	if id == 0 {
		t.Fatal("SaveScan devolvió id 0")
	}

	got, err := s.LatestScan(ctx)
	if err != nil {
		t.Fatalf("LatestScan: %v", err)
	}
	if got.ID != id {
		t.Fatalf("id = %d, quiero %d", got.ID, id)
	}
	if !got.ScannedAt.Equal(scannedAt) {
		t.Fatalf("scanned_at = %v, quiero %v", got.ScannedAt, scannedAt)
	}
	if string(got.Inventory) != string(inventory) {
		t.Fatalf("inventory = %s", got.Inventory)
	}
	if !reflect.DeepEqual(got.Findings, wantFindings) {
		t.Fatalf("findings = %+v, quiero %+v", got.Findings, wantFindings)
	}
	if !reflect.DeepEqual(got.Sources, wantSources) {
		t.Fatalf("sources = %+v, quiero %+v", got.Sources, wantSources)
	}
}

func TestLatestScanVacio(t *testing.T) {
	s := openTestStore(t)

	if _, err := s.LatestScan(context.Background()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("LatestScan sin escaneos = %v, quiero ErrNotFound", err)
	}
	if _, err := s.Scan(context.Background(), 1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Scan inexistente = %v, quiero ErrNotFound", err)
	}
}

func TestScanPorIDDevuelveElElegido(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	first, err := s.SaveScan(ctx, store.Scan{
		ScannedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Inventory: []byte(`{"scan":1}`),
	})
	if err != nil {
		t.Fatalf("SaveScan primero: %v", err)
	}
	second, err := s.SaveScan(ctx, store.Scan{
		ScannedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
		Inventory: []byte(`{"scan":2}`),
	})
	if err != nil {
		t.Fatalf("SaveScan segundo: %v", err)
	}

	got, err := s.Scan(ctx, first)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if got.ID != first || string(got.Inventory) != `{"scan":1}` {
		t.Fatalf("scan = %+v", got)
	}

	latest, err := s.LatestScan(ctx)
	if err != nil {
		t.Fatalf("LatestScan: %v", err)
	}
	if latest.ID != second {
		t.Fatalf("latest = %d, quiero %d", latest.ID, second)
	}
	if latest.Findings == nil || latest.Sources == nil {
		t.Fatalf("los slices deben venir vacíos, no nil: %+v", latest)
	}
}

func TestSaveScanEsPersistente(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scans.db")
	ctx := context.Background()

	first, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := first.SaveScan(ctx, store.Scan{
		ScannedAt: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
		Inventory: []byte(`{"scan":1}`),
	}); err != nil {
		t.Fatalf("SaveScan: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	second, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("reabrir: %v", err)
	}
	defer second.Close()

	got, err := second.LatestScan(ctx)
	if err != nil {
		t.Fatalf("LatestScan tras reabrir: %v", err)
	}
	if string(got.Inventory) != `{"scan":1}` {
		t.Fatalf("inventory = %s", got.Inventory)
	}
}

func TestSaveScanRevierteSiFalla(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	duplicated := store.Finding{Key: "CVE-2026-0001", Kind: store.FindingCVE, Severity: "ALTA", Priority: "actuar"}
	_, err := s.SaveScan(ctx, store.Scan{
		ScannedAt: time.Now().UTC(),
		Inventory: []byte(`{}`),
		Findings:  []store.Finding{duplicated, duplicated},
	})
	if err == nil {
		t.Fatal("SaveScan debía fallar con hallazgos duplicados")
	}

	if _, err := s.LatestScan(ctx); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("el lote fallido dejó un escaneo: %v", err)
	}
}

func TestSaveCacheYCache(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.Cache(ctx, store.CacheKEV); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Cache vacío = %v, quiero ErrNotFound", err)
	}

	first := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	if err := s.SaveCache(ctx, store.Cache{
		Name:      store.CacheKEV,
		UpdatedAt: first,
		Payload:   []byte("uno"),
	}); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	got, err := s.Cache(ctx, store.CacheKEV)
	if err != nil {
		t.Fatalf("Cache: %v", err)
	}
	if !got.UpdatedAt.Equal(first) || string(got.Payload) != "uno" {
		t.Fatalf("cache = %+v", got)
	}

	second := first.Add(24 * time.Hour)
	if err := s.SaveCache(ctx, store.Cache{
		Name:      store.CacheKEV,
		UpdatedAt: second,
		Payload:   []byte("dos"),
	}); err != nil {
		t.Fatalf("SaveCache actualiza: %v", err)
	}
	got, err = s.Cache(ctx, store.CacheKEV)
	if err != nil {
		t.Fatalf("Cache actualizado: %v", err)
	}
	if !got.UpdatedAt.Equal(second) || string(got.Payload) != "dos" {
		t.Fatalf("cache = %+v, quiero el segundo payload", got)
	}
}

func TestOpenCreaElDirectorio(t *testing.T) {
	path := filepath.Join(t.TempDir(), "datos", "local", "scans.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open con directorio nuevo: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
