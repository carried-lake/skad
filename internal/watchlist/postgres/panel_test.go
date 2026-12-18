package postgres

import (
	"context"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/fabian/skad/internal/watchlist"
	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

func filasPanel() *pgxmock.Rows {
	return pgxmock.NewRows([]string{
		"cve_id", "descripcion", "severidad", "fecha_publicacion",
		"cvss_score", "matches", "total", "criticas", "altas", "medias", "bajas",
		"sin_severidad",
	})
}

func TestMatchesPanelFiltrosYArgs(t *testing.T) {
	mock := nuevoMock(t)
	desde := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	hasta := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	mock.ExpectQuery(regexp.QuoteMeta("WITH coincidencias")).
		WithArgs("HIGH", desde, hasta, 25).
		WillReturnRows(filasPanel())

	_, err := New(mock).MatchesPanel(context.Background(), watchlist.PanelFilter{
		Severidad: " high ", Desde: &desde, Hasta: &hasta, Limite: 25,
	})
	if err != nil {
		t.Fatalf("MatchesPanel: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestMatchesPanelCursorConFecha(t *testing.T) {
	mock := nuevoMock(t)
	fecha := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cursor := &watchlist.PanelCursor{
		Rank: watchlist.RangoSeveridad("HIGH"), Fecha: &fecha, CVEID: "CVE-2026-0001",
	}
	mock.ExpectQuery(regexp.QuoteMeta("WITH coincidencias")).
		WithArgs(3, fecha, fecha, "CVE-2026-0001", 25).
		WillReturnRows(filasPanel())

	_, err := New(mock).MatchesPanel(context.Background(), watchlist.PanelFilter{Cursor: cursor})
	if err != nil {
		t.Fatalf("MatchesPanel: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestMatchesPanelCursorSinFecha(t *testing.T) {
	mock := nuevoMock(t)
	cursor := &watchlist.PanelCursor{
		Rank: 2, FechaNula: true, CVEID: "CVE-2026-0002",
	}
	mock.ExpectQuery(regexp.QuoteMeta("fecha_publicacion IS NULL")).
		WithArgs(2, "CVE-2026-0002", 25).
		WillReturnRows(filasPanel())

	_, err := New(mock).MatchesPanel(context.Background(), watchlist.PanelFilter{Cursor: cursor})
	if err != nil {
		t.Fatalf("MatchesPanel: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestMatchesPanelHost(t *testing.T) {
	mock := nuevoMock(t)
	mock.ExpectQuery(regexp.QuoteMeta("w.origin = 'scan' AND w.host = $1")).
		WithArgs("ci-web-01", "HIGH", 25).
		WillReturnRows(filasPanel())
	mock.ExpectQuery(regexp.QuoteMeta("w.origin = 'scan' AND w.host = $1")).
		WithArgs("ci-web-01", 25).
		WillReturnRows(filasPanel())

	_, err := New(mock).MatchesPanel(context.Background(), watchlist.PanelFilter{
		Host: " CI-WEB-01 ", Severidad: "high", Limite: 25,
	})
	if err != nil {
		t.Fatalf("MatchesPanel host+severidad: %v", err)
	}
	_, err = New(mock).MatchesPanel(context.Background(), watchlist.PanelFilter{
		Host: "ci-web-01", Limite: 25,
	})
	if err != nil {
		t.Fatalf("MatchesPanel host: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestMatchesPanelFiltraSinSeveridad(t *testing.T) {
	mock := nuevoMock(t)
	mock.ExpectQuery(regexp.QuoteMeta("NOT IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')")).
		WithArgs(25).
		WillReturnRows(filasPanel())

	_, err := New(mock).MatchesPanel(context.Background(), watchlist.PanelFilter{
		Severidad: watchlist.SeveridadSinDato,
	})
	if err != nil {
		t.Fatalf("MatchesPanel: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestDetalleCVEConProductosYMatches(t *testing.T) {
	mock := nuevoMock(t)
	cvss := 9.8
	mock.ExpectQuery(regexp.QuoteMeta("FROM cves WHERE cve_id")).
		WithArgs("cve-2026-0001").
		WillReturnRows(pgxmock.NewRows([]string{
			"cve_id", "descripcion", "severidad", "fecha_publicacion",
			"cvss_score", "cvss_vector",
		}).AddRow("CVE-2026-0001", "demo", "CRITICAL", nil, cvss, "CVSS:3.1/x"))
	mock.ExpectQuery(regexp.QuoteMeta("FROM cve_products WHERE cve_id")).
		WithArgs("cve-2026-0001").
		WillReturnRows(pgxmock.NewRows([]string{"vendor", "product", "cpe"}).
			AddRow("php", "php", "cpe:2.3:a:php:php:1").
			AddRow("php", "php-fpm", "cpe:2.3:a:php:php-fpm:1"))
	mock.ExpectQuery(regexp.QuoteMeta("FROM watchlist_items i")).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "label", "vendor", "product", "match_mode", "origin", "host", "aliases",
		}).AddRow("uuid-1", "php", "php", "php", watchlist.ModoExact, "manual", "",
			[]string{"php-fpm"}))

	detalle, err := New(mock).DetalleCVE(context.Background(), " CVE-2026-0001 ")
	if err != nil {
		t.Fatalf("DetalleCVE: %v", err)
	}
	if detalle.CVEID != "CVE-2026-0001" || len(detalle.Productos) != 2 ||
		len(detalle.Matches) != 2 {
		t.Fatalf("detalle = %+v", detalle)
	}
	if detalle.CVSS == nil || *detalle.CVSS != 9.8 || detalle.CVSSVector != "CVSS:3.1/x" {
		t.Fatalf("cvss = %+v", detalle)
	}
	if detalle.Matches[0].Mode != watchlist.ModoExact ||
		detalle.Matches[1].Mode != watchlist.ModoAlias {
		t.Fatalf("matches = %+v", detalle.Matches)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestDetalleCVEInexistente(t *testing.T) {
	mock := nuevoMock(t)
	mock.ExpectQuery(regexp.QuoteMeta("FROM cves WHERE cve_id")).
		WithArgs("cve-0000-0000").
		WillReturnError(pgx.ErrNoRows)

	_, err := New(mock).DetalleCVE(context.Background(), "CVE-0000-0000")
	if !errors.Is(err, watchlist.ErrNoEncontrado) {
		t.Fatalf("err = %v, esperado ErrNoEncontrado", err)
	}
}

func TestContarMatchesEtiqueta(t *testing.T) {
	mock := nuevoMock(t)
	mock.ExpectQuery(regexp.QuoteMeta("count(DISTINCT c.id)")).
		WithArgs("uuid-1").
		WillReturnRows(pgxmock.NewRows([]string{"count"}).AddRow(12))

	total, err := New(mock).ContarMatchesEtiqueta(context.Background(), "uuid-1")
	if err != nil || total != 12 {
		t.Fatalf("total = %d, err = %v", total, err)
	}
}

func TestCoberturaCVEs(t *testing.T) {
	mock := nuevoMock(t)
	mock.ExpectQuery(regexp.QuoteMeta("bool_or(cpe IS NOT NULL")).
		WillReturnRows(pgxmock.NewRows([]string{"total", "sin_producto", "sin_cpe"}).
			AddRow(int64(4458), int64(7), int64(6336)))

	got, err := New(mock).CoberturaCVEs(context.Background())
	if err != nil {
		t.Fatalf("CoberturaCVEs: %v", err)
	}
	if got.Total != 4458 || got.SinProducto != 7 || got.SinCPE != 6336 {
		t.Fatalf("cobertura = %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestUltimaSyncConFila(t *testing.T) {
	mock := nuevoMock(t)
	inicio := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	fin := inicio.Add(2 * time.Minute)
	mock.ExpectQuery(regexp.QuoteMeta("FROM sync_runs WHERE kind = 'cves'")).
		WillReturnRows(pgxmock.NewRows([]string{
			"started_at", "finished_at", "status", "items", "error",
		}).AddRow(inicio, fin, "ok", 143, ""))

	run, err := New(mock).UltimaSync(context.Background())
	if err != nil {
		t.Fatalf("UltimaSync: %v", err)
	}
	if run == nil || run.Status != "ok" || run.Items != 143 ||
		run.FinishedAt == nil || !run.FinishedAt.Equal(fin) {
		t.Fatalf("run = %+v", run)
	}
}

func TestUltimaSyncSinFilas(t *testing.T) {
	mock := nuevoMock(t)
	mock.ExpectQuery(regexp.QuoteMeta("FROM sync_runs WHERE kind = 'cves'")).
		WillReturnError(pgx.ErrNoRows)

	run, err := New(mock).UltimaSync(context.Background())
	if err != nil || run != nil {
		t.Fatalf("run = %+v, err = %v", run, err)
	}
}
