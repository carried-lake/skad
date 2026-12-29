package cvesync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fabian/skad/internal/cvesources"
	"github.com/fabian/skad/internal/nvd"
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

	h := New(Config{Pool: mock})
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

	h := New(Config{Pool: mock})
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
	mock.ExpectCommit()

	h := New(Config{Pool: mock})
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

	h := New(Config{Pool: mock})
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

	h := New(Config{Pool: mock})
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

	h := New(Config{Pool: mock, Client: fuente})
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

	h := New(Config{Pool: mock, Client: &fakeBackfillSource{}})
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

	h := New(Config{Pool: mock, Client: &fakeBackfillSource{}})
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

	h := New(Config{Pool: mock, Client: fakeSyncError{err: fallo}})
	if _, err := h.Run(context.Background()); !errors.Is(err, fallo) {
		t.Fatalf("Run = %v, esperado %v", err, fallo)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

type fakeCNASource struct {
	mu      sync.Mutex
	records map[string]cvesources.Record
	calls   []string
}

func (f *fakeCNASource) Name() string { return cvesources.SourceCIRCL }

func (f *fakeCNASource) ByID(_ context.Context, cveID string) (cvesources.Record, error) {
	f.mu.Lock()
	f.calls = append(f.calls, cveID)
	f.mu.Unlock()
	record, ok := f.records[cveID]
	if !ok {
		return cvesources.Record{}, cvesources.ErrNotFound
	}
	return record, nil
}

func TestEnriquecerProductosCNAEnCVEsSinProductos(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	mock.ExpectQuery(regexp.QuoteMeta("AND EXISTS (SELECT 1 FROM cve_products")).
		WithArgs([]string{"cve-2026-9001", "cve-2026-9002", "cve-2026-9004"}).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}).AddRow("cve-2026-9002"))

	nueva := nvd.CVE{ID: "CVE-2026-9001", Description: "nueva", Severity: "HIGH"}
	existente := nvd.CVE{
		ID: "CVE-2026-9002", Description: "existente", Severity: "LOW",
		Products: []nvd.Product{{Vendor: "php", Product: "php", CPE: "cpe:2.3:a:php:php:1"}},
	}
	existenteSinProductos := nvd.CVE{ID: "CVE-2026-9004", Description: "vieja sin productos"}
	cves := []nvd.CVE{nueva, existente, existenteSinProductos}
	fuente := &fakeCNASource{records: map[string]cvesources.Record{
		"cve-2026-9001": {
			CVEID: "CVE-2026-9001",
			Products: []cvesources.Product{
				{Vendor: "postgresql", Product: "postgresql"},
				{Vendor: "apache", Product: "http_server", CPE: "cpe:2.3:a:apache:http_server:2.4"},
			},
		},
		"cve-2026-9004": {
			CVEID:    "CVE-2026-9004",
			Products: []cvesources.Product{{Vendor: "linux", Product: "linux_kernel"}},
		},
	}}
	chain := cvesources.NewChain(cvesources.Options{Sources: []cvesources.Source{fuente}})
	h := New(Config{Pool: mock, Chain: chain})

	h.enriquecerProductosCNA(context.Background(), cves)

	if len(cves[0].Products) != 2 {
		t.Fatalf("productos de la nueva = %+v, esperado 2 de CNA", cves[0].Products)
	}
	if cves[0].Vendor != "postgresql" || cves[0].Product != "postgresql" {
		t.Fatalf("vendor/product principal = %q/%q", cves[0].Vendor, cves[0].Product)
	}
	if cves[0].Provenance["products"] != cvesources.SourceCIRCL ||
		cves[0].Provenance["description"] != cvesources.SourceNVD {
		t.Fatalf("procedencia = %+v", cves[0].Provenance)
	}
	if len(cves[1].Products) != 1 || cves[1].Products[0].CPE == "" {
		t.Fatalf("la CVE con productos no debe cambiar: %+v", cves[1].Products)
	}
	if len(cves[2].Products) != 1 || cves[2].Products[0].Product != "linux_kernel" {
		t.Fatalf("la CVE existente sin productos debe enriquecerse: %+v", cves[2].Products)
	}
	llamadas := map[string]int{}
	for _, id := range fuente.calls {
		llamadas[id]++
	}
	if len(fuente.calls) != 2 || llamadas["cve-2026-9001"] != 1 ||
		llamadas["cve-2026-9004"] != 1 {
		t.Fatalf("llamadas CNA = %v, esperado las dos sin productos", fuente.calls)
	}
	if h.Report().Fuentes[cvesources.SourceCIRCL] != 2 {
		t.Fatalf("fuentes reportadas = %+v", h.Report().Fuentes)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestEnriquecerFaltantesExistentesEnBase(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	mock.ExpectQuery(regexp.QuoteMeta("WHERE NOT EXISTS (SELECT 1 FROM cve_products p")).
		WithArgs(500).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}).AddRow("cve-2026-149865"))
	mock.ExpectBegin()
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_products")).
		WithArgs("cve-2026-149865", "cpan", "cookie", "").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	fuente := &fakeCNASource{records: map[string]cvesources.Record{
		"cve-2026-149865": {
			CVEID:    "CVE-2026-149865",
			Products: []cvesources.Product{{Vendor: "cpan", Product: "cookie"}},
		},
	}}
	chain := cvesources.NewChain(cvesources.Options{Sources: []cvesources.Source{fuente}})
	h := New(Config{Pool: mock, Chain: chain})
	h.enriquecerFaltantesExistentes(context.Background())
	if h.Report().Fuentes[cvesources.SourceCIRCL] != 1 {
		t.Fatalf("fuentes reportadas = %+v", h.Report().Fuentes)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

type fakeRecentSource struct {
	cves []nvd.CVE
}

func (f fakeRecentSource) GetRecent(context.Context, time.Time, int) ([]nvd.CVE, error) {
	return f.cves, nil
}

func (f fakeRecentSource) GetByID(context.Context, string) (*nvd.CVE, error) {
	return nil, nil
}

func TestRunEnriqueceNuevasConProductosCNA(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	publicado := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(regexp.QuoteMeta("INSERT INTO sync_runs")).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(11)))
	mock.ExpectQuery(regexp.QuoteMeta("AND EXISTS (SELECT 1 FROM cve_products")).
		WithArgs([]string{"cve-2026-9003"}).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}))
	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	provenance := map[string]string{
		"description": cvesources.SourceNVD,
		"severity":    cvesources.SourceNVD,
		"products":    cvesources.SourceCIRCL,
	}
	provenanceJSON, _ := json.Marshal(provenance)
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2026-9003", "nueva", "HIGH", "php", "php", "php", (*float64)(nil), "", publicado, publicado,
			"nvd", publicado, provenanceJSON).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2026-9003", "nvd", publicado, cvesources.StatusOK, provenanceJSON).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("DELETE FROM cve_products")).
		WithArgs("cve-2026-9003").
		WillReturnResult(pgxmock.NewResult("DELETE", 0))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_products")).
		WithArgs("cve-2026-9003", "php", "php", "").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()
	mock.ExpectQuery(regexp.QuoteMeta("WHERE NOT EXISTS (SELECT 1 FROM cve_products p")).
		WithArgs(500).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE sync_runs")).
		WithArgs(int64(11), "ok", 1, "").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	fuente := &fakeCNASource{records: map[string]cvesources.Record{
		"cve-2026-9003": {
			CVEID:    "CVE-2026-9003",
			Products: []cvesources.Product{{Vendor: "php", Product: "php"}},
		},
	}}
	chain := cvesources.NewChain(cvesources.Options{Sources: []cvesources.Source{fuente}})
	h := New(Config{
		Pool: mock,
		Client: fakeRecentSource{cves: []nvd.CVE{{
			ID: "CVE-2026-9003", Description: "nueva", Severity: "HIGH",
			Published: publicado, LastModified: publicado,
		}}},
		Chain: chain,
		Days:  7,
	})
	n, err := h.Run(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("Run = %d, %v", n, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

type fakeRecentBloqueante struct {
	iniciado chan struct{}
	liberar  chan struct{}
}

func (f *fakeRecentBloqueante) GetRecent(context.Context, time.Time, int) ([]nvd.CVE, error) {
	close(f.iniciado)
	<-f.liberar
	return nil, nil
}

func (f *fakeRecentBloqueante) GetByID(context.Context, string) (*nvd.CVE, error) {
	return nil, nil
}

func TestRunRechazaEjecucionConcurrente(t *testing.T) {
	fuente := &fakeRecentBloqueante{
		iniciado: make(chan struct{}),
		liberar:  make(chan struct{}),
	}
	s := New(Config{Client: fuente, Days: 7})

	done := make(chan error, 1)
	go func() {
		_, err := s.Run(context.Background())
		done <- err
	}()
	select {
	case <-fuente.iniciado:
	case <-time.After(2 * time.Second):
		t.Fatal("el primer Run no arrancó")
	}

	if _, err := s.Run(context.Background()); !errors.Is(err, ErrSyncEnCurso) {
		t.Fatalf("segundo Run = %v, esperado %v", err, ErrSyncEnCurso)
	}

	close(fuente.liberar)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("primer Run = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("el primer Run no terminó")
	}
}

func TestReportDevuelveCopiaIndependiente(t *testing.T) {
	s := New(Config{})
	s.resetReport()
	s.addSource("nvd", 2)
	s.markDegraded("fuente caída")
	s.setSynced(5)

	primero := s.Report()
	primero.Fuentes["nvd"] = 99
	primero.Fuentes["otra"] = 1
	primero.Avisos[0] = "mutado"

	segundo := s.Report()
	if segundo.Fuentes["nvd"] != 2 || len(segundo.Fuentes) != 1 {
		t.Fatalf("fuentes = %+v, esperado copia intacta", segundo.Fuentes)
	}
	if len(segundo.Avisos) != 1 || segundo.Avisos[0] != "fuente caída" {
		t.Fatalf("avisos = %+v, esperado copia intacta", segundo.Avisos)
	}
	if segundo.Sincronizados != 5 || !segundo.Degradado {
		t.Fatalf("reporte = %+v", segundo)
	}
}
