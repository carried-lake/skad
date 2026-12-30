package postgres

import (
	"context"
	"regexp"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/pashagolub/pgxmock/v4"
)

func TestActividadRecienteStore(t *testing.T) {
	mock := nuevoMockPostgres(t)
	store := New(mock)
	ctx := context.Background()

	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	mock.ExpectQuery(regexp.QuoteMeta(`
		SELECT host, received_at, services, mapped
		FROM scans
		ORDER BY received_at DESC, id DESC
		LIMIT $1`)).
		WithArgs(3).
		WillReturnRows(pgxmock.NewRows([]string{"host", "received_at", "services", "mapped"}).
			AddRow("ci-web-01", t0.Add(3*time.Minute), 10, 7).
			AddRow("ci-db-01", t0.Add(1*time.Minute), 5, 4))
	mock.ExpectQuery(regexp.QuoteMeta(`
		SELECT host, received_at, key, from_state, to_state, note
		FROM triage_history
		ORDER BY received_at DESC, id DESC
		LIMIT $1`)).
		WithArgs(3).
		WillReturnRows(pgxmock.NewRows([]string{
			"host", "received_at", "key", "from_state", "to_state", "note",
		}).
			AddRow("ci-web-01", t0.Add(2*time.Minute), "cve:CVE-2026-1:apache2",
				"nuevo", "mitigado", "parche pendiente").
			AddRow("ci-db-01", t0.Add(30*time.Second), "exposure:telnet:tcp/23",
				nil, "en_revision", ""))

	got, err := store.ActividadReciente(ctx, 3)
	if err != nil {
		t.Fatalf("ActividadReciente: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("actividad = %+v, quiero 3 entradas", got)
	}
	if got[0].Tipo != ingest.ActividadScan || got[0].Host != "ci-web-01" ||
		!got[0].Fecha.Equal(t0.Add(3*time.Minute)) || got[0].Servicios != 10 ||
		got[0].Mapeados != 7 {
		t.Fatalf("primera = %+v", got[0])
	}
	if got[1].Tipo != ingest.ActividadTriaje || got[1].Host != "ci-web-01" ||
		got[1].Clave != "cve:CVE-2026-1:apache2" ||
		got[1].EstadoAnterior != "nuevo" || got[1].EstadoNuevo != "mitigado" ||
		got[1].Nota != "parche pendiente" {
		t.Fatalf("segunda = %+v", got[1])
	}
	if got[2].Tipo != ingest.ActividadScan || got[2].Host != "ci-db-01" {
		t.Fatalf("tercera = %+v", got[2])
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestActividadRecienteStoreLimitYAlta(t *testing.T) {
	mock := nuevoMockPostgres(t)
	store := New(mock)
	ctx := context.Background()

	if got, err := store.ActividadReciente(ctx, 0); err != nil || len(got) != 0 {
		t.Fatalf("límite 0 = %+v, err = %v", got, err)
	}

	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	mock.ExpectQuery(regexp.QuoteMeta(`
		SELECT host, received_at, services, mapped
		FROM scans
		ORDER BY received_at DESC, id DESC
		LIMIT $1`)).
		WithArgs(10).
		WillReturnRows(pgxmock.NewRows([]string{"host", "received_at", "services", "mapped"}))
	mock.ExpectQuery(regexp.QuoteMeta(`
		SELECT host, received_at, key, from_state, to_state, note
		FROM triage_history
		ORDER BY received_at DESC, id DESC
		LIMIT $1`)).
		WithArgs(10).
		WillReturnRows(pgxmock.NewRows([]string{
			"host", "received_at", "key", "from_state", "to_state", "note",
		}).AddRow("ci-web-01", t0, "k1", nil, "en_revision", ""))

	got, err := store.ActividadReciente(ctx, 10)
	if err != nil {
		t.Fatalf("ActividadReciente: %v", err)
	}
	if len(got) != 1 || got[0].Tipo != ingest.ActividadTriaje ||
		got[0].EstadoAnterior != "" || got[0].EstadoNuevo != "en_revision" {
		t.Fatalf("alta = %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}
