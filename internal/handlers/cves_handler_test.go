package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/models"
	"github.com/pashagolub/pgxmock/v4"
)

var columnasCVE = []string{
	"id", "cve_id", "descripcion", "severidad", "producto", "fecha_publicacion", "creado_en",
}

func TestListarCVEsConFechaNula(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	const id = "11111111-1111-1111-1111-111111111111"
	creado := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	rows := pgxmock.NewRows(columnasCVE).
		AddRow(id, "cve-2024-1", "d", "HIGH", "p", nil, creado).
		AddRow("22222222-2222-2222-2222-222222222222", "cve-2024-2", "d2", "LOW", "p2", nil, creado)

	mock.ExpectQuery(regexp.QuoteMeta(
		"SELECT id, cve_id, descripcion, severidad, producto, fecha_publicacion, creado_en",
	)).WithArgs(2).WillReturnRows(rows)

	h := &CVEsHandler{Pool: mock}
	req := httptest.NewRequest(http.MethodGet, "/api/cves?limit=1", nil)
	rec := httptest.NewRecorder()

	h.Listar(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, esperado 200: %s", rec.Code, rec.Body.String())
	}
	var resp Paginated[models.CVE]
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if len(resp.Data) != 1 {
		t.Fatalf("data = %d filas, esperado 1", len(resp.Data))
	}
	if resp.Data[0].FechaPublicacion != nil {
		t.Fatalf("fecha_publicacion = %v, esperado nil", resp.Data[0].FechaPublicacion)
	}
	if resp.NextCursor == nil {
		t.Fatal("next_cursor nil, esperado cursor para la fila nula")
	}
	cursor, err := decodeCursor(*resp.NextCursor)
	if err != nil {
		t.Fatalf("decodeCursor: %v", err)
	}
	if cursor.Fecha != nil || cursor.ID != id {
		t.Fatalf("cursor = %+v, esperado sin fecha e id %s", cursor, id)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestNormalizarSeveridad(t *testing.T) {
	cases := map[string]string{
		"":         "",
		"high":     "HIGH",
		" High ":   "HIGH",
		"critical": "CRITICAL",
		"HIGH":     "HIGH",
	}

	for in, want := range cases {
		if got := normalizarSeveridad(in); got != want {
			t.Fatalf("normalizarSeveridad(%q) = %q, esperado %q", in, got, want)
		}
	}
}

func TestCrearYListarCVESeveridadNormalizada(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	const id = "44444444-4444-4444-4444-444444444444"
	creado := time.Date(2024, 2, 3, 4, 5, 6, 0, time.UTC)
	fila := []any{id, "cve-2024-10", "d", "HIGH", "p", nil, creado}

	mock.ExpectQuery(regexp.QuoteMeta(
		"INSERT INTO cves (cve_id, descripcion, severidad, producto, fecha_publicacion)",
	)).WithArgs("cve-2024-10", "d", "HIGH", "p", (*time.Time)(nil)).
		WillReturnRows(pgxmock.NewRows(columnasCVE).AddRow(fila...))

	h := &CVEsHandler{Pool: mock}
	req := httptest.NewRequest(http.MethodPost, "/api/cves",
		strings.NewReader(`{"cve_id":"CVE-2024-10","descripcion":"d","severidad":"high","producto":"p"}`))
	rec := httptest.NewRecorder()
	h.Crear(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("POST status = %d, esperado 201: %s", rec.Code, rec.Body.String())
	}
	var creadoResp models.CVE
	if err := json.Unmarshal(rec.Body.Bytes(), &creadoResp); err != nil {
		t.Fatalf("JSON POST: %v", err)
	}
	if creadoResp.Severidad != "HIGH" {
		t.Fatalf("severidad guardada = %q, esperado HIGH", creadoResp.Severidad)
	}

	mock.ExpectQuery(regexp.QuoteMeta("UPPER(severidad) = UPPER($1)")).
		WithArgs("HIGH", 51).
		WillReturnRows(pgxmock.NewRows(columnasCVE).AddRow(fila...))

	req = httptest.NewRequest(http.MethodGet, "/api/cves?severidad=HIGH", nil)
	rec = httptest.NewRecorder()
	h.Listar(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, esperado 200: %s", rec.Code, rec.Body.String())
	}
	var resp Paginated[models.CVE]
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON GET: %v", err)
	}
	if len(resp.Data) != 1 || resp.Data[0].Severidad != "HIGH" {
		t.Fatalf("data = %+v, esperado una fila HIGH", resp.Data)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestCrearCVEsinFecha(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	const id = "33333333-3333-3333-3333-333333333333"
	creado := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	rows := pgxmock.NewRows(columnasCVE).
		AddRow(id, "cve-2024-9", "", "", "", nil, creado)

	mock.ExpectQuery(regexp.QuoteMeta(
		"INSERT INTO cves (cve_id, descripcion, severidad, producto, fecha_publicacion)",
	)).WithArgs("cve-2024-9", "", "", "", (*time.Time)(nil)).WillReturnRows(rows)

	h := &CVEsHandler{Pool: mock}
	req := httptest.NewRequest(http.MethodPost, "/api/cves", strings.NewReader(`{"cve_id":"CVE-2024-9"}`))
	rec := httptest.NewRecorder()

	h.Crear(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, esperado 201: %s", rec.Code, rec.Body.String())
	}
	var creadoResp models.CVE
	if err := json.Unmarshal(rec.Body.Bytes(), &creadoResp); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if creadoResp.FechaPublicacion != nil {
		t.Fatalf("fecha_publicacion = %v, esperado nil", creadoResp.FechaPublicacion)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}
