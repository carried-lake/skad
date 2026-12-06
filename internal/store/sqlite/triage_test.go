package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/store"
	"github.com/fabian/api-noticias-y-cves/internal/store/sqlite"
	"github.com/fabian/api-noticias-y-cves/internal/triage"
)

func TestTriageUpsertYReabrir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scans.db")
	ctx := context.Background()

	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	updated := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	entry := store.TriageEntry{
		Key:       "cve:apache2:CVE-2026-0001",
		State:     triage.EnRevision,
		Note:      "mirando el parche",
		UpdatedAt: updated,
	}
	if err := s.SetTriage(ctx, entry); err != nil {
		t.Fatalf("SetTriage: %v", err)
	}

	got, err := s.Triage(ctx, entry.Key)
	if err != nil {
		t.Fatalf("Triage: %v", err)
	}
	if got.State != triage.EnRevision || got.Note != entry.Note {
		t.Fatalf("triage = %+v", got)
	}
	if !got.UpdatedAt.Equal(updated) {
		t.Fatalf("fecha = %v, quiero %v", got.UpdatedAt, updated)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("reabrir: %v", err)
	}
	defer reopened.Close()

	got, err = reopened.Triage(ctx, entry.Key)
	if err != nil {
		t.Fatalf("Triage tras reabrir: %v", err)
	}
	if got.State != triage.EnRevision || got.Note != entry.Note {
		t.Fatalf("triage tras reabrir = %+v", got)
	}
}

func TestTriageAll(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	entries := []store.TriageEntry{
		{Key: "cve:apache2:CVE-2026-0001", State: triage.Mitigado, Note: "parche", UpdatedAt: now},
		{Key: "telnet-23", State: triage.RiesgoAceptado, UpdatedAt: now.Add(time.Minute)},
	}
	for _, entry := range entries {
		if err := s.SetTriage(ctx, entry); err != nil {
			t.Fatalf("SetTriage(%s): %v", entry.Key, err)
		}
	}

	all, err := s.TriageAll(ctx)
	if err != nil {
		t.Fatalf("TriageAll: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("entries = %d, quiero 2", len(all))
	}
	if all[entries[0].Key].State != triage.Mitigado {
		t.Fatalf("estado = %q", all[entries[0].Key].State)
	}
	if all[entries[1].Key].State != triage.RiesgoAceptado {
		t.Fatalf("estado = %q", all[entries[1].Key].State)
	}
}

func TestTriageEstadoInvalidoNoEscribe(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	err := s.SetTriage(ctx, store.TriageEntry{
		Key:   "cve:apache2:CVE-2026-0001",
		State: triage.State("ignorado"),
	})
	if !errors.Is(err, triage.ErrEstadoInvalido) {
		t.Fatalf("error = %v, quiero ErrEstadoInvalido", err)
	}
	if _, err := s.Triage(ctx, "cve:apache2:CVE-2026-0001"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Triage = %v, quiero ErrNotFound", err)
	}
	if _, err := s.Triage(ctx, "no-existe"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Triage inexistente = %v, quiero ErrNotFound", err)
	}
}
