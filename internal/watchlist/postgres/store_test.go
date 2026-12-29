package postgres

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/watchlist"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pashagolub/pgxmock/v4"
)

func nuevoMock(t *testing.T) pgxmock.PgxPoolIface {
	t.Helper()
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	t.Cleanup(mock.Close)
	return mock
}

func esperarInicioAlta(mock pgxmock.PgxPoolIface, ocupaciones ...watchlist.OcupacionActiva) {
	rows := pgxmock.NewRows([]string{"label", "aliases"})
	for _, ocupacion := range ocupaciones {
		rows.AddRow(ocupacion.Etiqueta, ocupacion.Aliases)
	}
	mock.ExpectBegin()
	mock.ExpectExec(regexp.QuoteMeta("SELECT pg_advisory_xact_lock(hashtext($1))")).
		WithArgs("watchlist:write").
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery(regexp.QuoteMeta("FROM watchlist_items i")).
		WillReturnRows(rows)
}

func TestCreateNormalizaYDevuelveAliases(t *testing.T) {
	mock := nuevoMock(t)
	esperarInicioAlta(mock, watchlist.OcupacionActiva{
		Etiqueta: "php", Aliases: []string{"php8"},
	})
	mock.ExpectQuery(regexp.QuoteMeta("INSERT INTO watchlist_items")).
		WithArgs("apache http server", "apache", "http_server",
			watchlist.ModoExact, []string{"apache2", "httpd"}).
		WillReturnRows(pgxmock.NewRows([]string{"id", "label", "vendor", "product", "match_mode"}).
			AddRow("uuid-1", "apache http server", "apache", "http_server", watchlist.ModoExact))
	mock.ExpectCommit()

	item, err := New(mock).Create(context.Background(), watchlist.ItemInput{
		Label: "  Apache   HTTP Server ", Vendor: "Apache", Product: "HTTP_Server",
		Aliases: "httpd, Apache2",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if item.ID != "uuid-1" || item.Label != "apache http server" ||
		item.Vendor != "apache" || item.Product != "http_server" ||
		item.Mode != watchlist.ModoExact ||
		strings.Join(item.Aliases, ",") != "apache2,httpd" {
		t.Fatalf("item = %+v", item)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestCreateEtiquetaDuplicada(t *testing.T) {
	mock := nuevoMock(t)
	esperarInicioAlta(mock)
	mock.ExpectQuery(regexp.QuoteMeta("INSERT INTO watchlist_items")).
		WithArgs("php", "php", "php", watchlist.ModoExact, []string{}).
		WillReturnError(&pgconn.PgError{Code: "23505"})
	mock.ExpectRollback()

	_, err := New(mock).Create(context.Background(), watchlist.ItemInput{
		Label: "PHP", Vendor: "php", Product: "php",
	})
	if !errors.Is(err, watchlist.ErrEtiquetaDuplicada) {
		t.Fatalf("err = %v, esperado ErrEtiquetaDuplicada", err)
	}
}

func TestCreateAliasEnConflicto(t *testing.T) {
	mock := nuevoMock(t)
	esperarInicioAlta(mock, watchlist.OcupacionActiva{Etiqueta: "php8"})
	mock.ExpectRollback()

	_, err := New(mock).Create(context.Background(), watchlist.ItemInput{
		Label: "PHP", Aliases: "php8",
	})
	if !errors.Is(err, watchlist.ErrValidacion) {
		t.Fatalf("err = %v, esperado ErrValidacion", err)
	}
	if !strings.Contains(err.Error(), "php8") {
		t.Fatalf("err = %v, esperado que nombre el alias", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestCreateAliasEnConflictoConAliasActivo(t *testing.T) {
	mock := nuevoMock(t)
	esperarInicioAlta(mock, watchlist.OcupacionActiva{
		Etiqueta: "apache", Aliases: []string{"apache2"},
	})
	mock.ExpectRollback()

	_, err := New(mock).Create(context.Background(), watchlist.ItemInput{
		Label: "PHP", Aliases: "apache2",
	})
	if !errors.Is(err, watchlist.ErrValidacion) {
		t.Fatalf("err = %v, esperado ErrValidacion", err)
	}
	if !strings.Contains(err.Error(), "apache2") {
		t.Fatalf("err = %v, esperado que nombre el alias", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestListDevuelveAliases(t *testing.T) {
	mock := nuevoMock(t)
	mock.ExpectQuery(regexp.QuoteMeta("FROM watchlist_items i")).
		WillReturnRows(pgxmock.NewRows([]string{"id", "label", "vendor", "product", "match_mode", "origin", "host", "aliases"}).
			AddRow("uuid-1", "php", "php", "php", watchlist.ModoExact, "manual", "", []string{"php8", "php-fpm"}).
			AddRow("uuid-2", "postgresql", "postgresql", "postgresql", watchlist.ModoExact, "manual", "", []string{}))

	items, err := New(mock).List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("items = %d, esperado 2", len(items))
	}
	if strings.Join(items[0].Aliases, ",") != "php8,php-fpm" || items[1].ID != "uuid-2" {
		t.Fatalf("items = %+v", items)
	}
}

func TestDeleteInexistente(t *testing.T) {
	mock := nuevoMock(t)
	mock.ExpectExec(regexp.QuoteMeta("UPDATE watchlist_items SET deleted_at = now()")).
		WithArgs("uuid-x").
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))

	err := New(mock).Delete(context.Background(), "uuid-x")
	if !errors.Is(err, watchlist.ErrNoEncontrado) {
		t.Fatalf("err = %v, esperado ErrNoEncontrado", err)
	}
}

func TestMatchesUnaFilaPorCVE(t *testing.T) {
	mock := nuevoMock(t)
	matches := []byte(`[
		{"label":"php","mode":"exact","vendor":"php","product":"php"},
		{"label":"php","mode":"alias","vendor":"php","product":"php-fpm","alias":"php-fpm"}
	]`)
	mock.ExpectQuery(regexp.QuoteMeta("WITH coincidencias")).
		WithArgs(25).
		WillReturnRows(pgxmock.NewRows([]string{
			"cve_id", "descripcion", "severidad", "fecha_publicacion",
			"cvss_score", "matches", "total", "criticas", "altas", "medias", "bajas",
			"sin_severidad",
		}).AddRow("CVE-2026-0001", "demo", "HIGH", nil, nil, matches,
			int64(1), int64(0), int64(1), int64(0), int64(0), int64(0)))

	res, err := New(mock).Matches(context.Background())
	if err != nil {
		t.Fatalf("Matches: %v", err)
	}
	if res.Total != 1 || len(res.Items) != 1 {
		t.Fatalf("resultado = %+v", res)
	}
	if len(res.Items[0].Matches) != 2 || len(res.Items[0].Labels) != 1 {
		t.Fatalf("item = %+v", res.Items[0])
	}
	if res.Items[0].Matches[0].Mode != watchlist.ModoExact {
		t.Fatalf("orden = %+v", res.Items[0].Matches)
	}
}

func TestMatchesOrdenYTotal(t *testing.T) {
	mock := nuevoMock(t)
	fecha := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	cvss := 9.8
	mock.ExpectQuery(regexp.QuoteMeta("WITH coincidencias")).
		WithArgs(25).
		WillReturnRows(pgxmock.NewRows([]string{
			"cve_id", "descripcion", "severidad", "fecha_publicacion",
			"cvss_score", "matches", "total", "criticas", "altas", "medias", "bajas",
			"sin_severidad",
		}).
			AddRow("CVE-2026-0001", "crítica", "CRITICAL", fecha, cvss,
				[]byte(`[{"label":"php","mode":"exact","vendor":"php","product":"php"}]`), int64(2), int64(1), int64(0), int64(0), int64(0), int64(1)).
			AddRow("CVE-2026-0002", "alta", "HIGH", nil, nil,
				[]byte(`[{"label":"php","mode":"exact","vendor":"php","product":"php"}]`), int64(2), int64(1), int64(0), int64(0), int64(0), int64(1)))

	res, err := New(mock).Matches(context.Background())
	if err != nil {
		t.Fatalf("Matches: %v", err)
	}
	if res.Total != 2 || len(res.Items) != 2 {
		t.Fatalf("resultado = %+v", res)
	}
	if res.Items[0].CVEID != "CVE-2026-0001" || res.Items[1].Fecha != nil {
		t.Fatalf("items = %+v", res.Items)
	}
	if res.Criticas != 1 || res.Altas != 0 || res.SinSeveridad != 1 {
		t.Fatalf("conteos = %+v", res)
	}
}

func TestMatchesSinResultados(t *testing.T) {
	mock := nuevoMock(t)
	mock.ExpectQuery(regexp.QuoteMeta("WITH coincidencias")).
		WithArgs(25).
		WillReturnRows(pgxmock.NewRows([]string{
			"cve_id", "descripcion", "severidad", "fecha_publicacion",
			"cvss_score", "matches", "total", "criticas", "altas", "medias", "bajas",
			"sin_severidad",
		}))

	res, err := New(mock).Matches(context.Background())
	if err != nil {
		t.Fatalf("Matches: %v", err)
	}
	if res.Total != 0 || len(res.Items) != 0 {
		t.Fatalf("resultado = %+v", res)
	}
}
