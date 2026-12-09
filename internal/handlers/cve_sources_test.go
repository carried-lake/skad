package handlers

import (
	"context"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/cvesources"
	"github.com/pashagolub/pgxmock/v4"
)

type fallbackSource struct {
	records map[string]cvesources.Record
	ids     []string
}

func (f *fallbackSource) Name() string { return cvesources.SourceCIRCL }

func (f *fallbackSource) ByID(_ context.Context, cveID string) (cvesources.Record, error) {
	record, ok := f.records[cveID]
	if !ok {
		return cvesources.Record{}, cvesources.ErrNotFound
	}
	return record, nil
}

func (f *fallbackSource) List(context.Context, time.Time) ([]string, error) {
	return append([]string{}, f.ids...), nil
}

func TestSyncRespaldoListadoCIRCL(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	publicado := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	score := 9.8
	source := &fallbackSource{
		ids: []string{"CVE-2026-9001"},
		records: map[string]cvesources.Record{
			"CVE-2026-9001": {
				CVEID: "CVE-2026-9001", Description: "respaldo", Severity: "CRITICAL",
				CVSSScore: &score, Published: publicado, Updated: publicado,
			},
		},
	}
	chain := cvesources.NewChain(cvesources.Options{Sources: []cvesources.Source{source}})

	mock.ExpectQuery(regexp.QuoteMeta("INSERT INTO sync_runs")).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(9)))
	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2026-9001", "respaldo", "CRITICAL", "", "", "", &score, "", publicado, publicado,
			"circl", publicado, provFrom("circl", "description", "cvss", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2026-9001", "circl", publicado, cvesources.StatusOK, provFrom("circl", "description", "cvss", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()
	mock.ExpectExec(regexp.QuoteMeta("UPDATE sync_runs")).
		WithArgs(int64(9), "ok", 1, "").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	h := &CVESyncHandler{Pool: mock, Client: fakeSyncError{err: errors.New("NVD caído")}, Chain: chain}
	if n, err := h.Run(context.Background()); err != nil || n != 1 {
		t.Fatalf("Run = %d, %v", n, err)
	}
	report := h.Report()
	if !report.Degradado {
		t.Error("degradado = false, quería true")
	}
	if report.Fuentes["circl"] != 1 {
		t.Errorf("fuentes = %v", report.Fuentes)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestBackfillUsaCadena(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	publicado := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	score := 7.5
	source := &fallbackSource{
		records: map[string]cvesources.Record{
			"CVE-2026-9100": {
				CVEID: "CVE-2026-9100", Description: "vieja sin cpe", Severity: "HIGH",
				CVSSScore: &score, Published: publicado, Updated: publicado,
			},
		},
	}
	chain := cvesources.NewChain(cvesources.Options{Sources: []cvesources.Source{source}})

	mock.ExpectQuery(regexp.QuoteMeta("SELECT cve_id FROM cves WHERE vendor IS NULL AND product IS NULL")).
		WithArgs(100).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}).AddRow("cve-2026-9100"))

	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2026-9100", "vieja sin cpe", "HIGH", "", "", "", &score, "", publicado, publicado,
			"circl", publicado, provFrom("circl", "description", "cvss", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2026-9100", "circl", publicado, cvesources.StatusOK, provFrom("circl", "description", "cvss", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	fuente := &fakeBackfillSource{errs: map[string]error{"cve-2026-9100": errors.New("NVD caído")}}
	h := &CVESyncHandler{Pool: mock, Client: fuente, Chain: chain}

	enriquecidas, err := h.Backfill(context.Background(), 100)
	if err != nil || enriquecidas != 1 {
		t.Fatalf("Backfill = %d, %v", enriquecidas, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}
