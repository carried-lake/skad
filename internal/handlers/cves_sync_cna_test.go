package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/fabian/skad/internal/cvesources"
	"github.com/fabian/skad/internal/nvd"
	"github.com/pashagolub/pgxmock/v4"
)

type fuenteCNABloqueada struct {
	mu    sync.Mutex
	calls int
}

func (f *fuenteCNABloqueada) Name() string { return cvesources.SourceCIRCL }

func (f *fuenteCNABloqueada) ByID(ctx context.Context, _ string) (cvesources.Record, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	<-ctx.Done()
	return cvesources.Record{}, ctx.Err()
}

func (f *fuenteCNABloqueada) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestResolverProductosCNADetieneAlCancelar(t *testing.T) {
	ids := make([]string, 0, 100)
	for i := 0; i < 100; i++ {
		ids = append(ids, "cve-2026-"+string(rune('1'+i%9))+"000")
	}
	fuente := &fuenteCNABloqueada{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	inicio := time.Now()
	resolverProductosCNA(ctx, fuente, ids, 4)
	if elapsed := time.Since(inicio); elapsed > time.Second {
		t.Fatalf("resolverProductosCNA tardó %s tras cancelar", elapsed)
	}
	if calls := fuente.total(); calls > 16 {
		t.Fatalf("llamadas tras cancelar = %d, no debe seguir lanzando trabajo", calls)
	}
}

func TestEnriquecerProductosCNAUsaFuenteCNA(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()
	mock.ExpectQuery(regexp.QuoteMeta("AND EXISTS (SELECT 1 FROM cve_products")).
		WithArgs([]string{"cve-2026-9001"}).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}))

	rapida := &fakeCNASource{records: map[string]cvesources.Record{
		"cve-2026-9001": {
			CVEID:    "CVE-2026-9001",
			Products: []cvesources.Product{{Vendor: "postgresql", Product: "postgresql"}},
		},
	}}
	lenta := &fuenteCNABloqueada{}
	chain := cvesources.NewChain(cvesources.Options{Sources: []cvesources.Source{lenta}})
	h := &CVESyncHandler{Pool: mock, CNA: rapida, Chain: chain}
	cves := []nvd.CVE{{ID: "CVE-2026-9001"}}

	h.enriquecerProductosCNA(context.Background(), cves)

	if len(cves[0].Products) != 1 || cves[0].Products[0].Product != "postgresql" {
		t.Fatalf("productos = %+v", cves[0].Products)
	}
	if lenta.total() != 0 {
		t.Fatalf("se usó la cadena CIRCL lenta en vez de la fuente CNA: %d", lenta.total())
	}
	if h.Report().Fuentes[cvesources.SourceCIRCL] != 1 {
		t.Fatalf("fuentes reportadas = %+v", h.Report().Fuentes)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestPresupuestoCNADerivaDeSourceTimeout(t *testing.T) {
	h := &CVESyncHandler{SourceTimeout: 50 * time.Millisecond}
	if got := h.presupuestoEnriquecimientoCNA(1); got != 100*time.Millisecond {
		t.Fatalf("presupuesto con 1 CVE = %s, esperado 100ms", got)
	}
	if got := h.presupuestoEnriquecimientoCNA(8); got != 100*time.Millisecond {
		t.Fatalf("presupuesto con 8 CVEs = %s, esperado 100ms", got)
	}
	if got := h.presupuestoEnriquecimientoCNA(9); got != 150*time.Millisecond {
		t.Fatalf("presupuesto con 9 CVEs = %s, esperado 150ms", got)
	}
	sinConfig := &CVESyncHandler{}
	if got := sinConfig.presupuestoEnriquecimientoCNA(1); got != 2*cnaSourceTimeoutDefault {
		t.Fatalf("presupuesto por defecto = %s, esperado %s", got, 2*cnaSourceTimeoutDefault)
	}
}

func TestEnriquecerCNAUsaPresupuestoConfigurado(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()
	mock.ExpectQuery(regexp.QuoteMeta("AND EXISTS (SELECT 1 FROM cve_products")).
		WithArgs([]string{"cve-2026-9001"}).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}))

	bloqueada := &fuenteCNABloqueada{}
	h := &CVESyncHandler{Pool: mock, CNA: bloqueada, SourceTimeout: 60 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cves := []nvd.CVE{{ID: "CVE-2026-9001"}}

	inicio := time.Now()
	h.enriquecerProductosCNA(ctx, cves)
	elapsed := time.Since(inicio)
	presupuesto := h.presupuestoEnriquecimientoCNA(1)
	if elapsed < presupuesto-10*time.Millisecond || elapsed > time.Second {
		t.Fatalf("enriquecimiento tardó %s, presupuesto derivado %s", elapsed, presupuesto)
	}
	if bloqueada.total() != 1 {
		t.Fatalf("llamadas CNA = %d, esperado 1", bloqueada.total())
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

type fuenteCNALenta struct{ demora time.Duration }

func (f *fuenteCNALenta) Name() string { return cvesources.SourceCIRCL }

func (f *fuenteCNALenta) ByID(ctx context.Context, cveID string) (cvesources.Record, error) {
	select {
	case <-time.After(f.demora):
		return cvesources.Record{
			CVEID:    cveID,
			Products: []cvesources.Product{{Vendor: "php", Product: "php"}},
		}, nil
	case <-ctx.Done():
		return cvesources.Record{}, ctx.Err()
	}
}

func TestEnriquecerCNAEsperaRequestLentaDentroDelPresupuesto(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()
	mock.ExpectQuery(regexp.QuoteMeta("AND EXISTS (SELECT 1 FROM cve_products")).
		WithArgs([]string{"cve-2026-9004"}).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}))

	h := &CVESyncHandler{
		Pool:          mock,
		CNA:           &fuenteCNALenta{demora: 50 * time.Millisecond},
		SourceTimeout: 80 * time.Millisecond,
	}
	cves := []nvd.CVE{{ID: "CVE-2026-9004"}}
	h.enriquecerProductosCNA(context.Background(), cves)
	if len(cves[0].Products) != 1 || cves[0].Products[0].Product != "php" {
		t.Fatalf("productos = %+v, la request lenta debió completarse", cves[0].Products)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestBackfillResuelveCNAConfigurado(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	publicado := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	actualizado := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	score := 7.5
	cna := &fakeCNASource{records: map[string]cvesources.Record{
		"cve-2026-9500": {
			CVEID: "CVE-2026-9500", Description: "desde cna", Severity: "HIGH",
			CVSSScore: &score, CVSSVector: "CVSS:3.1/X",
			Products:  []cvesources.Product{{Vendor: "apache", Product: "http_server"}},
			Published: publicado, Updated: actualizado,
		},
	}}
	provenance := provFrom(cvesources.SourceCIRCL, "description", "cvss", "products", "severity")

	mock.ExpectQuery(regexp.QuoteMeta("SELECT cve_id FROM cves WHERE vendor IS NULL AND product IS NULL")).
		WithArgs(100).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}).AddRow("cve-2026-9500"))
	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2026-9500", "desde cna", "HIGH", "http_server", "apache", "http_server",
			&score, "CVSS:3.1/X", publicado, actualizado, "circl", actualizado, provenance).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2026-9500", "circl", actualizado, cvesources.StatusOK, provenance).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("DELETE FROM cve_products")).
		WithArgs("cve-2026-9500").
		WillReturnResult(pgxmock.NewResult("DELETE", 0))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_products")).
		WithArgs("cve-2026-9500", "apache", "http_server", "").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	cliente := &fakeBackfillSource{errs: map[string]error{"cve-2026-9500": errors.New("NVD caído")}}
	h := &CVESyncHandler{Pool: mock, Client: cliente, CNA: cna}
	enriquecidas, err := h.Backfill(context.Background(), 100)
	if err != nil || enriquecidas != 1 {
		t.Fatalf("Backfill = %d, %v", enriquecidas, err)
	}
	if len(cna.calls) != 1 || cna.calls[0] != "cve-2026-9500" {
		t.Fatalf("llamadas CNA = %v", cna.calls)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestBackfillAportaProductosCNAANVD(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	publicado := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
	actualizado := time.Date(2026, 11, 4, 10, 0, 0, 0, time.UTC)
	cna := &fakeCNASource{records: map[string]cvesources.Record{
		"cve-2026-9501": {
			CVEID:    "CVE-2026-9501",
			Products: []cvesources.Product{{Vendor: "php", Product: "php"}},
		},
	}}
	provenanceJSON, _ := json.Marshal(map[string]string{
		"description": cvesources.SourceNVD,
		"severity":    cvesources.SourceNVD,
		"products":    cvesources.SourceCIRCL,
	})

	mock.ExpectQuery(regexp.QuoteMeta("SELECT cve_id FROM cves WHERE vendor IS NULL AND product IS NULL")).
		WithArgs(100).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}).AddRow("cve-2026-9501"))
	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2026-9501", "desde nvd", "HIGH", "php", "php", "php",
			(*float64)(nil), "", publicado, actualizado, "nvd", actualizado, provenanceJSON).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2026-9501", "nvd", actualizado, cvesources.StatusOK, provenanceJSON).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("DELETE FROM cve_products")).
		WithArgs("cve-2026-9501").
		WillReturnResult(pgxmock.NewResult("DELETE", 0))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_products")).
		WithArgs("cve-2026-9501", "php", "php", "").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	cliente := &fakeBackfillSource{cves: map[string]*nvd.CVE{
		"cve-2026-9501": {
			ID: "CVE-2026-9501", Description: "desde nvd", Severity: "HIGH",
			Published: publicado, LastModified: actualizado,
		},
	}}
	h := &CVESyncHandler{Pool: mock, Client: cliente, CNA: cna}
	enriquecidas, err := h.Backfill(context.Background(), 100)
	if err != nil || enriquecidas != 1 {
		t.Fatalf("Backfill = %d, %v", enriquecidas, err)
	}
	if len(cna.calls) != 1 || cna.calls[0] != "cve-2026-9501" {
		t.Fatalf("llamadas CNA = %v", cna.calls)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestBackfillCaeACadenaSiCNAFalta(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	publicado := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	cna := &fakeCNASource{records: map[string]cvesources.Record{}}
	chain := cvesources.NewChain(cvesources.Options{Sources: []cvesources.Source{&fallbackSource{
		records: map[string]cvesources.Record{
			"CVE-2026-9502": {
				CVEID: "CVE-2026-9502", Description: "desde cadena", Severity: "MEDIUM",
				Published: publicado, Updated: publicado,
			},
		},
	}}})
	provenance := provFrom(cvesources.SourceCIRCL, "description", "severity")

	mock.ExpectQuery(regexp.QuoteMeta("SELECT cve_id FROM cves WHERE vendor IS NULL AND product IS NULL")).
		WithArgs(100).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}).AddRow("cve-2026-9502"))
	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2026-9502", "desde cadena", "MEDIUM", "", "", "",
			(*float64)(nil), "", publicado, publicado, "circl", publicado, provenance).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_source_attempts")).
		WithArgs("cve-2026-9502", "circl", publicado, cvesources.StatusOK, provenance).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	cliente := &fakeBackfillSource{errs: map[string]error{"cve-2026-9502": errors.New("NVD caído")}}
	h := &CVESyncHandler{Pool: mock, Client: cliente, CNA: cna, Chain: chain}
	enriquecidas, err := h.Backfill(context.Background(), 100)
	if err != nil || enriquecidas != 1 {
		t.Fatalf("Backfill = %d, %v", enriquecidas, err)
	}
	if len(cna.calls) != 1 {
		t.Fatalf("llamadas CNA = %v, esperado intento antes de cadena", cna.calls)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestEnriquecerProductosCNAOmiteCVEsConProductosDeNVD(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()
	mock.ExpectQuery(regexp.QuoteMeta("AND EXISTS (SELECT 1 FROM cve_products")).
		WithArgs([]string{"cve-2026-9001"}).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id"}))

	fuente := &fakeCNASource{records: map[string]cvesources.Record{
		"cve-2026-9001": {
			CVEID:    "CVE-2026-9001",
			Products: []cvesources.Product{{Vendor: "apache", Product: "http_server"}},
		},
	}}
	h := &CVESyncHandler{Pool: mock, CNA: fuente}
	cves := []nvd.CVE{{
		ID: "CVE-2026-9001",
		Products: []nvd.Product{{
			Vendor: "php", Product: "php", CPE: "cpe:2.3:a:php:php:8.4:*:*:*:*:*:*:*",
		}},
	}}

	h.enriquecerProductosCNA(context.Background(), cves)

	if len(fuente.calls) != 0 {
		t.Fatalf("se consultó CNA para una CVE que ya traía productos de NVD: %v", fuente.calls)
	}
	if len(cves[0].Products) != 1 || cves[0].Products[0].Product != "php" {
		t.Fatalf("productos = %+v", cves[0].Products)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}
