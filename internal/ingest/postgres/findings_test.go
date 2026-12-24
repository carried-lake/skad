package postgres

import (
	"context"
	"regexp"
	"testing"
	"time"

	"github.com/fabian/skad/internal/triage"
	"github.com/pashagolub/pgxmock/v4"
)

func TestHallazgosHostConsulta(t *testing.T) {
	mock := nuevoMockPostgres(t)
	store := New(mock)
	ctx := context.Background()

	mock.ExpectQuery(regexp.QuoteMeta(`
	SELECT key, COALESCE(kind, 'cve'), COALESCE(cve_id, ''), service, COALESCE(version, ''),
	       COALESCE(fixed_version, ''), severity, evidence, COALESCE(source, ''),
	       COALESCE(priority, ''), exposed, kev, COALESCE(kev_added, ''),
	       epss, epss_percentile
	FROM findings
	WHERE host = $1
	ORDER BY key`)).
		WithArgs("ci-web-01").
		WillReturnRows(pgxmock.NewRows([]string{
			"key", "kind", "cve_id", "service", "version",
			"fixed_version", "severity", "evidence", "source",
			"priority", "exposed", "kev", "kev_added", "epss", "epss_percentile",
		}).
			AddRow(
				"cve:CVE-2026-0001:apache2", "cve", "CVE-2026-0001", "apache2",
				"2.4.62-1", "2.4.66-1", "ALTA", "escucha en 0.0.0.0:80", "osv",
				"actuar", true, true, "2026-01-15", 0.91, 0.98,
			).
			AddRow(
				"exposure:telnet:tcp/23", "telnet", "", "tcp/23",
				"", "", "media", "ss: 0.0.0.0:23 (todas)", "",
				"revisar", false, false, "", nil, nil,
			))

	got, err := store.HallazgosHost(ctx, "ci-web-01")
	if err != nil {
		t.Fatalf("HallazgosHost: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("hallazgos = %+v", got)
	}
	f := got[0]
	if f.Key != "cve:CVE-2026-0001:apache2" || f.Kind != "cve" ||
		f.CVEID != "CVE-2026-0001" || f.Service != "apache2" ||
		f.Version != "2.4.62-1" || f.FixedVersion != "2.4.66-1" ||
		f.Severity != "ALTA" || f.Evidence != "escucha en 0.0.0.0:80" ||
		f.Source != "osv" || f.Priority != "actuar" || !f.Exposed || !f.KEV ||
		f.KEVDateAdded != "2026-01-15" || f.EPSS == nil || *f.EPSS != 0.91 ||
		f.EPSSPercentile == nil || *f.EPSSPercentile != 0.98 {
		t.Fatalf("finding = %+v", f)
	}
	exp := got[1]
	if exp.Kind != "telnet" || exp.CVEID != "" || exp.Version != "" ||
		exp.Priority != "revisar" || exp.EPSS != nil || exp.EPSSPercentile != nil {
		t.Fatalf("exposición = %+v", exp)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestTouchHostSeen(t *testing.T) {
	mock := nuevoMockPostgres(t)
	store := New(mock)
	ctx := context.Background()

	mock.ExpectExec(regexp.QuoteMeta(`
		INSERT INTO host_status (host, last_seen)
		VALUES ($1, now())
		ON CONFLICT (host) DO UPDATE SET last_seen = now()`)).
		WithArgs("ci-web-01").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	if err := store.TouchHostSeen(ctx, "  CI-WEB-01 "); err != nil {
		t.Fatalf("TouchHostSeen: %v", err)
	}
	if err := store.TouchHostSeen(ctx, "  "); err == nil {
		t.Fatal("host vacío debía fallar")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestTriageHostConsulta(t *testing.T) {
	mock := nuevoMockPostgres(t)
	store := New(mock)
	ctx := context.Background()
	updated := time.Date(2026, 12, 6, 17, 0, 0, 0, time.UTC)

	mock.ExpectQuery(regexp.QuoteMeta(`
		SELECT key, state, note, updated_at
		FROM triage_states
		WHERE host = $1
		ORDER BY key`)).
		WithArgs("ci-web-01").
		WillReturnRows(pgxmock.NewRows([]string{"key", "state", "note", "updated_at"}).
			AddRow("cve:CVE-2026-0001:apache2", "mitigado", "parche", updated).
			AddRow("exposure:telnet:tcp/23", "riesgo_aceptado", "red interna", updated))

	got, err := store.TriageHost(ctx, "ci-web-01")
	if err != nil {
		t.Fatalf("TriageHost: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("triage = %+v", got)
	}
	entry := got["cve:CVE-2026-0001:apache2"]
	if entry.State != triage.Mitigado || entry.Note != "parche" ||
		!entry.UpdatedAt.Equal(updated) {
		t.Fatalf("entrada = %+v", entry)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}
