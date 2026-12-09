package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/cvesources"
	"github.com/fabian/api-noticias-y-cves/internal/nvd"
	"github.com/pashagolub/pgxmock/v4"
)

// prov arma la procedencia JSON de una CVE de NVD con los campos indicados.
func prov(fields ...string) []byte { return provFrom("nvd", fields...) }

func provFrom(source string, fields ...string) []byte {
	out := make(map[string]string, len(fields))
	for _, field := range fields {
		out[field] = source
	}
	raw, _ := json.Marshal(out)
	return raw
}

func TestPersistCVEConfirmaLote(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	ctx := context.Background()
	publicado := time.Date(2024, 6, 1, 12, 0, 0, 0, time.UTC)
	actualizado := time.Date(2024, 6, 2, 13, 0, 0, 0, time.UTC)
	score := 9.8
	cves := []nvd.CVE{
		{
			ID: "CVE-2024-1", Description: "uno", Severity: " high ",
			Vendor: "apache", Product: "http_server", CVSSScore: &score,
			CVSSVector: "CVSS:3.1/x", Published: publicado, LastModified: actualizado,
			Products: []nvd.Product{{Vendor: "apache", Product: "http_server", CPE: "cpe:2.3:a:apache:http_server:1"}},
		},
		{
			ID: "CVE-2024-2", Description: "dos", Severity: "low",
			Product: "php", Published: publicado, LastModified: actualizado,
			Products: []nvd.Product{{Vendor: "php", Product: "php", CPE: "cpe:2.3:a:php:php:1"}},
		},
	}

	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2024-1", "uno", "HIGH", "http_server", "apache", "http_server", &score, "CVSS:3.1/x", publicado, actualizado, "nvd", actualizado, prov("description", "cvss", "products", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2024-1", "nvd", actualizado, cvesources.StatusOK, prov("description", "cvss", "products", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("DELETE FROM cve_products")).
		WithArgs("cve-2024-1").
		WillReturnResult(pgxmock.NewResult("DELETE", 0))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_products")).
		WithArgs("cve-2024-1", "apache", "http_server", "cpe:2.3:a:apache:http_server:1").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2024-2", "dos", "LOW", "php", "", "php", (*float64)(nil), "", publicado, actualizado, "nvd", actualizado, prov("description", "products", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2024-2", "nvd", actualizado, cvesources.StatusOK, prov("description", "products", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("DELETE FROM cve_products")).
		WithArgs("cve-2024-2").
		WillReturnResult(pgxmock.NewResult("DELETE", 0))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_products")).
		WithArgs("cve-2024-2", "php", "php", "cpe:2.3:a:php:php:1").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	h := &CVESyncHandler{Pool: mock}
	sincronizados, err := h.persist(ctx, cves)
	if err != nil {
		t.Fatalf("persist: %v", err)
	}
	if sincronizados != 2 {
		t.Fatalf("sincronizados = %d, esperado 2", sincronizados)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestPersistCVEReemplazaProductos(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	publicado := time.Date(2024, 6, 3, 12, 0, 0, 0, time.UTC)
	cve := nvd.CVE{
		ID: "CVE-2024-3", Description: "tres", Severity: "MEDIUM",
		Vendor: "apache", Product: "http_server", Published: publicado, LastModified: publicado,
		Products: []nvd.Product{
			{Vendor: " apache ", Product: " HTTP_SERVER ", CPE: "cpe:2.3:a:apache:http_server:1"},
			{Vendor: "php", Product: "php", CPE: "cpe:2.3:a:php:php:1"},
		},
	}

	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2024-3", "tres", "MEDIUM", "http_server", "apache", "http_server", (*float64)(nil), "", publicado, publicado, "nvd", publicado, prov("description", "products", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2024-3", "nvd", publicado, cvesources.StatusOK, prov("description", "products", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("DELETE FROM cve_products")).
		WithArgs("cve-2024-3").
		WillReturnResult(pgxmock.NewResult("DELETE", 2))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_products")).
		WithArgs("cve-2024-3", "apache", "http_server", "cpe:2.3:a:apache:http_server:1").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_products")).
		WithArgs("cve-2024-3", "php", "php", "cpe:2.3:a:php:php:1").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	h := &CVESyncHandler{Pool: mock}
	sincronizados, err := h.persist(context.Background(), []nvd.CVE{cve})
	if err != nil {
		t.Fatalf("persist: %v", err)
	}
	if sincronizados != 1 {
		t.Fatalf("sincronizados = %d, esperado 1", sincronizados)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestPersistCVESinProductosConservaCVE(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	publicado := time.Date(2024, 6, 4, 12, 0, 0, 0, time.UTC)
	cve := nvd.CVE{
		ID: "CVE-2024-4", Description: "sin productos", Severity: "LOW",
		Product: "viejo", Published: publicado, LastModified: publicado,
	}

	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2024-4", "sin productos", "LOW", "viejo", "", "viejo", (*float64)(nil), "", publicado, publicado, "nvd", publicado, prov("description", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2024-4", "nvd", publicado, cvesources.StatusOK, prov("description", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("DELETE FROM cve_products")).
		WithArgs("cve-2024-4").
		WillReturnResult(pgxmock.NewResult("DELETE", 1))
	mock.ExpectCommit()

	h := &CVESyncHandler{Pool: mock}
	sincronizados, err := h.persist(context.Background(), []nvd.CVE{cve})
	if err != nil {
		t.Fatalf("persist: %v", err)
	}
	if sincronizados != 1 {
		t.Fatalf("sincronizados = %d, esperado 1", sincronizados)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestPersistCVERevierteLoteYRegistraError(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	var logs bytes.Buffer
	anterior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(anterior) })

	ctx := context.Background()
	publicado := time.Date(2024, 6, 2, 12, 0, 0, 0, time.UTC)
	cves := []nvd.CVE{
		{
			ID: "CVE-2024-1", Description: "uno", Severity: "HIGH",
			Product: "p", Published: publicado, LastModified: publicado,
			Products: []nvd.Product{{Vendor: "v", Product: "p", CPE: "cpe:2.3:a:v:p:1"}},
		},
		{
			ID: "CVE-2024-2", Description: "dos", Severity: "LOW",
			Product: "q", Published: publicado, LastModified: publicado,
			Products: []nvd.Product{{Vendor: "v", Product: "q", CPE: "cpe:2.3:a:v:q:1"}},
		},
	}
	fallo := errors.New("violación de restricción")

	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2024-1", "uno", "HIGH", "p", "", "p", (*float64)(nil), "", publicado, publicado, "nvd", publicado, prov("description", "products", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2024-1", "nvd", publicado, cvesources.StatusOK, prov("description", "products", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("DELETE FROM cve_products")).
		WithArgs("cve-2024-1").
		WillReturnResult(pgxmock.NewResult("DELETE", 0))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_products")).
		WithArgs("cve-2024-1", "v", "p", "cpe:2.3:a:v:p:1").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2024-2", "dos", "LOW", "q", "", "q", (*float64)(nil), "", publicado, publicado, "nvd", publicado, prov("description", "products", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2024-2", "nvd", publicado, cvesources.StatusOK, prov("description", "products", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("DELETE FROM cve_products")).
		WithArgs("cve-2024-2").
		WillReturnResult(pgxmock.NewResult("DELETE", 0))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_products")).
		WithArgs("cve-2024-2", "v", "q", "cpe:2.3:a:v:q:1").
		WillReturnError(fallo)
	mock.ExpectRollback()

	h := &CVESyncHandler{Pool: mock}
	sincronizados, err := h.persist(ctx, cves)
	if err == nil {
		t.Fatal("persist devolvió nil, esperado error")
	}
	if !errors.Is(err, fallo) && !strings.Contains(err.Error(), "cve-2024-2") {
		t.Fatalf("error = %v, esperado mención a cve-2024-2", err)
	}
	if sincronizados != 0 {
		t.Fatalf("sincronizados = %d, esperado 0 (lote revertido)", sincronizados)
	}

	salida := logs.String()
	if !strings.Contains(salida, "cve-2024-2") {
		t.Fatalf("logs sin el cve_id del fallo: %s", salida)
	}
	if !strings.Contains(salida, "violación de restricción") {
		t.Fatalf("logs sin el error del batch: %s", salida)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestPersistCVELoteVacioNoAbreTransaccion(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	h := &CVESyncHandler{Pool: mock}
	sincronizados, err := h.persist(context.Background(), []nvd.CVE{{ID: ""}})
	if err != nil {
		t.Fatalf("persist: %v", err)
	}
	if sincronizados != 0 {
		t.Fatalf("sincronizados = %d, esperado 0", sincronizados)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

type fakeBackfillSource struct {
	cves  map[string]*nvd.CVE
	errs  map[string]error
	calls []string
}

func (f *fakeBackfillSource) GetRecent(context.Context, time.Time, int) ([]nvd.CVE, error) {
	return nil, nil
}

func (f *fakeBackfillSource) GetByID(_ context.Context, cveID string) (*nvd.CVE, error) {
	f.calls = append(f.calls, cveID)
	if err := f.errs[cveID]; err != nil {
		return nil, err
	}
	return f.cves[cveID], nil
}

func TestBackfillEnriqueceYContinuaConErrores(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	var logs bytes.Buffer
	anterior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(anterior) })

	publicado := time.Date(2024, 7, 1, 12, 0, 0, 0, time.UTC)
	actualizado := time.Date(2024, 7, 2, 12, 0, 0, 0, time.UTC)
	fallo := errors.New("NVD caído")
	fuente := &fakeBackfillSource{
		cves: map[string]*nvd.CVE{
			"cve-2020-1": {
				ID: "CVE-2020-1", Description: "vieja", Severity: "HIGH",
				Vendor: "apache", Product: "http_server", Published: publicado, LastModified: actualizado,
				Products: []nvd.Product{{Vendor: "apache", Product: "http_server", CPE: "cpe:2.3:a:apache:http_server:1"}},
			},
		},
		errs: map[string]error{"cve-2020-2": fallo},
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT cve_id FROM cves WHERE vendor IS NULL AND product IS NULL")).
		WithArgs(100).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}).
			AddRow("cve-2020-1").
			AddRow("cve-2020-2"))

	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2020-1", "vieja", "HIGH", "http_server", "apache", "http_server", (*float64)(nil), "", publicado, actualizado, "nvd", actualizado, prov("description", "products", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2020-1", "nvd", actualizado, cvesources.StatusOK, prov("description", "products", "severity")).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("DELETE FROM cve_products")).
		WithArgs("cve-2020-1").
		WillReturnResult(pgxmock.NewResult("DELETE", 0))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_products")).
		WithArgs("cve-2020-1", "apache", "http_server", "cpe:2.3:a:apache:http_server:1").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	h := &CVESyncHandler{Pool: mock, Client: fuente}
	enriquecidas, err := h.Backfill(context.Background(), 100)
	if enriquecidas != 1 {
		t.Fatalf("enriquecidas = %d, esperado 1", enriquecidas)
	}
	if err == nil || !strings.Contains(err.Error(), "cve-2020-2") {
		t.Fatalf("error = %v, esperado mención a cve-2020-2", err)
	}
	if len(fuente.calls) != 2 || fuente.calls[0] != "cve-2020-1" || fuente.calls[1] != "cve-2020-2" {
		t.Fatalf("llamadas = %v, esperado ambas CVEs en orden", fuente.calls)
	}
	if !strings.Contains(logs.String(), "cve-2020-2") {
		t.Fatalf("logs sin el cve_id del fallo: %s", logs.String())
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestBackfillSinFilasNoAbreTransaccion(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	mock.ExpectQuery(regexp.QuoteMeta("SELECT cve_id FROM cves WHERE vendor IS NULL AND product IS NULL")).
		WithArgs(50).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}))

	h := &CVESyncHandler{Pool: mock, Client: &fakeBackfillSource{}}
	enriquecidas, err := h.Backfill(context.Background(), 50)
	if err != nil {
		t.Fatalf("Backfill: %v", err)
	}
	if enriquecidas != 0 {
		t.Fatalf("enriquecidas = %d, esperado 0", enriquecidas)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestRunRegistraSyncRunOK(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	mock.ExpectQuery(regexp.QuoteMeta("INSERT INTO sync_runs")).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(7)))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE sync_runs")).
		WithArgs(int64(7), "ok", 0, "").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	h := &CVESyncHandler{Pool: mock, Client: &fakeBackfillSource{}}
	sincronizados, err := h.Run(context.Background())
	if err != nil || sincronizados != 0 {
		t.Fatalf("Run = %d, %v", sincronizados, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

type fakeSyncError struct{ err error }

func (f fakeSyncError) GetRecent(context.Context, time.Time, int) ([]nvd.CVE, error) {
	return nil, f.err
}

func (f fakeSyncError) GetByID(context.Context, string) (*nvd.CVE, error) {
	return nil, f.err
}

func TestRunRegistraSyncRunError(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	fallo := errors.New("NVD caído")
	mock.ExpectQuery(regexp.QuoteMeta("INSERT INTO sync_runs")).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(8)))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE sync_runs")).
		WithArgs(int64(8), "error", 0, "NVD caído").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	h := &CVESyncHandler{Pool: mock, Client: fakeSyncError{err: fallo}}
	if _, err := h.Run(context.Background()); !errors.Is(err, fallo) {
		t.Fatalf("Run = %v, esperado %v", err, fallo)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}
