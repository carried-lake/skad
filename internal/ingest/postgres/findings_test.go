package postgres

import (
	"context"
	"regexp"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

func TestHallazgosHostConsulta(t *testing.T) {
	mock := nuevoMockPostgres(t)
	store := New(mock)
	ctx := context.Background()

	mock.ExpectQuery(regexp.QuoteMeta(`
	SELECT key, cve_id, service, version,
	       COALESCE(fixed_version, ''), severity, evidence, COALESCE(source, '')
	FROM findings
	WHERE host = $1
	ORDER BY key`)).
		WithArgs("ci-web-01").
		WillReturnRows(pgxmock.NewRows([]string{
			"key", "cve_id", "service", "version", "fixed_version",
			"severity", "evidence", "source",
		}).AddRow(
			"cve:CVE-2026-0001:apache2", "CVE-2026-0001", "apache2",
			"2.4.62-1", "2.4.66-1", "ALTA", "escucha en 0.0.0.0:80", "osv",
		))

	got, err := store.HallazgosHost(ctx, "ci-web-01")
	if err != nil {
		t.Fatalf("HallazgosHost: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("hallazgos = %+v", got)
	}
	f := got[0]
	if f.Key != "cve:CVE-2026-0001:apache2" || f.CVEID != "CVE-2026-0001" ||
		f.Service != "apache2" || f.Version != "2.4.62-1" ||
		f.FixedVersion != "2.4.66-1" || f.Severity != "ALTA" ||
		f.Evidence != "escucha en 0.0.0.0:80" || f.Source != "osv" {
		t.Fatalf("finding = %+v", f)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}
