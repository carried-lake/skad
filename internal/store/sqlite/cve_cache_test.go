package sqlite_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/fabian/api-noticias-y-cves/internal/cvesources"
	"github.com/fabian/api-noticias-y-cves/internal/store/sqlite"
)

func TestCacheCVEIdempotente(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	ctx := context.Background()
	fetched := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	score := 9.8
	record := cvesources.Record{
		CVEID:       "CVE-2026-1234",
		Description: "primera",
		Severity:    "CRITICAL",
		CVSSScore:   &score,
		Provenance:  map[string]string{"description": "circl"},
		Sources:     []cvesources.SourceStatus{{Name: "circl", Status: cvesources.StatusOK}},
		FetchedAt:   fetched,
	}
	if err := s.SaveCVECache(ctx, record); err != nil {
		t.Fatalf("SaveCVECache: %v", err)
	}

	record.Description = "segunda"
	if err := s.SaveCVECache(ctx, record); err != nil {
		t.Fatalf("SaveCVECache segunda: %v", err)
	}

	got, err := s.CVECache(ctx, "CVE-2026-1234")
	if err != nil {
		t.Fatalf("CVECache: %v", err)
	}
	if got.Description != "segunda" {
		t.Errorf("Description = %q", got.Description)
	}
	if !got.FetchedAt.Equal(fetched) {
		t.Errorf("FetchedAt = %v", got.FetchedAt)
	}
	if got.Provenance["description"] != "circl" {
		t.Errorf("Provenance = %+v", got.Provenance)
	}

	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatalf("abrir conexión de verificación: %v", err)
	}
	defer db.Close()
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cve_source_cache`).Scan(&count); err != nil {
		t.Fatalf("contar: %v", err)
	}
	if count != 1 {
		t.Errorf("filas = %d, quería 1", count)
	}
}
