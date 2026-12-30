package postgres

import (
	"reflect"
	"testing"
	"time"

	"github.com/fabian/skad/internal/triage"
)

func TestHistorialTriageDiff(t *testing.T) {
	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	entrada := func(key string, state triage.State, note string, at time.Time) triage.Entry {
		return triage.Entry{Key: key, State: state, Note: note, UpdatedAt: at}
	}

	t.Run("alta de clave", func(t *testing.T) {
		entries := []triage.Entry{entrada("k1", triage.EnRevision, "rev", base)}
		got := diffTriage(map[string]triage.Entry{}, entries)
		want := []triageChange{{
			Key: "k1", FromState: "", ToState: triage.EnRevision,
			Note: "rev", ChangedAt: base,
		}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("diff = %+v, quiero %+v", got, want)
		}
	})

	t.Run("cambio de estado o nota", func(t *testing.T) {
		prev := map[string]triage.Entry{
			"k1": entrada("k1", triage.Nuevo, "", base),
			"k2": entrada("k2", triage.EnRevision, "igual", base),
		}
		entries := []triage.Entry{
			entrada("k1", triage.Mitigado, "parche pendiente", base.Add(2*time.Hour)),
			entrada("k2", triage.EnRevision, "igual", base),
		}
		got := diffTriage(prev, entries)
		want := []triageChange{{
			Key: "k1", FromState: triage.Nuevo, ToState: triage.Mitigado,
			Note: "parche pendiente", ChangedAt: base.Add(2 * time.Hour),
		}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("diff = %+v, quiero %+v", got, want)
		}
	})

	t.Run("cambio solo de nota", func(t *testing.T) {
		prev := map[string]triage.Entry{"k1": entrada("k1", triage.Nuevo, "", base)}
		entries := []triage.Entry{entrada("k1", triage.Nuevo, "nota nueva", base.Add(time.Hour))}
		got := diffTriage(prev, entries)
		if len(got) != 1 || got[0].FromState != triage.Nuevo ||
			got[0].ToState != triage.Nuevo || got[0].Note != "nota nueva" {
			t.Fatalf("diff = %+v", got)
		}
	})

	t.Run("snapshot identico no registra", func(t *testing.T) {
		prev := map[string]triage.Entry{"k1": entrada("k1", triage.Mitigado, "ok", base)}
		entries := []triage.Entry{entrada("k1", triage.Mitigado, "ok", base.Add(time.Hour))}
		if got := diffTriage(prev, entries); len(got) != 0 {
			t.Fatalf("diff = %+v, quiero vacío", got)
		}
	})

	t.Run("clave que desaparece no registra", func(t *testing.T) {
		prev := map[string]triage.Entry{"k1": entrada("k1", triage.Mitigado, "ok", base)}
		if got := diffTriage(prev, nil); len(got) != 0 {
			t.Fatalf("diff = %+v, quiero vacío", got)
		}
	})

	t.Run("cambio de estado conserva nota nueva", func(t *testing.T) {
		prev := map[string]triage.Entry{"k1": entrada("k1", triage.Nuevo, "vieja", base)}
		entries := []triage.Entry{entrada("k1", triage.RiesgoAceptado, "aceptado", base.Add(time.Hour))}
		got := diffTriage(prev, entries)
		if len(got) != 1 || got[0].FromState != triage.Nuevo ||
			got[0].ToState != triage.RiesgoAceptado || got[0].Note != "aceptado" {
			t.Fatalf("diff = %+v", got)
		}
	})

	t.Run("varias claves ordenadas", func(t *testing.T) {
		entries := []triage.Entry{
			entrada("k2", triage.Mitigado, "", base),
			entrada("k1", triage.Nuevo, "", base),
		}
		got := diffTriage(map[string]triage.Entry{}, entries)
		if len(got) != 2 || got[0].Key != "k1" || got[1].Key != "k2" {
			t.Fatalf("diff = %+v", got)
		}
	})
}
