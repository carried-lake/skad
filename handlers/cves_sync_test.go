package handlers

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/nvd"
	"github.com/pashagolub/pgxmock/v4"
)

func TestPersistCVEConfirmaLote(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	ctx := context.Background()
	publicado := time.Date(2024, 6, 1, 12, 0, 0, 0, time.UTC)
	cves := []nvd.CVE{
		{ID: "CVE-2024-1", Description: "uno", Severity: " high ", Product: "p", Published: publicado},
		{ID: "CVE-2024-2", Description: "dos", Severity: "low", Product: "q", Published: publicado},
	}

	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2024-1", "uno", "HIGH", "p", publicado).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2024-2", "dos", "LOW", "q", publicado).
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
		{ID: "CVE-2024-1", Description: "uno", Severity: "HIGH", Product: "p", Published: publicado},
		{ID: "CVE-2024-2", Description: "dos", Severity: "LOW", Product: "q", Published: publicado},
	}
	fallo := errors.New("violación de restricción")

	mock.ExpectBegin()
	batch := mock.ExpectBatch()
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2024-1", "uno", "HIGH", "p", publicado).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	batch.ExpectExec(regexp.QuoteMeta("INSERT INTO cves")).
		WithArgs("cve-2024-2", "dos", "LOW", "q", publicado).
		WillReturnError(fallo)
	mock.ExpectRollback()

	h := &CVESyncHandler{Pool: mock}
	sincronizados, err := h.persist(ctx, cves)
	if err == nil {
		t.Fatal("persist devolvió nil, esperado error")
	}
	if !errors.Is(err, fallo) && !strings.Contains(err.Error(), "CVE-2024-2") {
		t.Fatalf("error = %v, esperado mención a CVE-2024-2", err)
	}
	if sincronizados != 0 {
		t.Fatalf("sincronizados = %d, esperado 0 (lote revertido)", sincronizados)
	}

	salida := logs.String()
	if !strings.Contains(salida, "CVE-2024-2") {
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
