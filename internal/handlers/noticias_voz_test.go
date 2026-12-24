package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/models"
	"github.com/fabian/skad/internal/voz"
	"github.com/pashagolub/pgxmock/v4"
)

var columnasNoticia = []string{
	"id", "hn_id", "titulo", "url", "contenido", "autor", "puntuacion",
	"fuente", "fecha_publicacion", "creado_en", "categorias",
}

type noticiaVozResp struct {
	Data []struct {
		ID               string               `json:"id"`
		HnID             int64                `json:"hn_id"`
		Titulo           string               `json:"titulo"`
		URL              string               `json:"url"`
		Fuente           string               `json:"fuente"`
		Categorias       []string             `json:"categorias"`
		FechaPublicacion *time.Time           `json:"fecha_publicacion"`
		CreadoEn         time.Time            `json:"creado_en"`
		Voz              []voz.Interpretacion `json:"voz"`
	} `json:"data"`
	NextCursor *string `json:"next_cursor"`
}

func noticiaFila(id string, hnID int64, titulo, url string, fecha time.Time) []any {
	return []any{
		id, hnID, titulo, url, "", "autor", 10, "Hacker News",
		&fecha, fecha, []string{"top"},
	}
}

func columnasMeta() []string {
	return []string{"cve_id", "severidad", "producto"}
}

func columnasHallazgo() []string {
	return []string{"cve_id", "host", "exposed", "kev", "kev_added", "epss", "fixed_version", "scanned_at"}
}

func esperarVozVacia(mock pgxmock.PgxPoolIface, ids []string) {
	mock.ExpectQuery(`FROM cves\s+WHERE cve_id = ANY\(\$1::text\[\]\)`).
		WithArgs(ids).
		WillReturnRows(pgxmock.NewRows(columnasMeta()))
	mock.ExpectQuery(`FROM findings f\s+JOIN scans s ON s\.id = f\.scan_id\s+WHERE lower\(f\.cve_id\) = ANY\(\$1::text\[\]\)`).
		WithArgs(ids).
		WillReturnRows(pgxmock.NewRows(columnasHallazgo()))
}

func TestNoticiasVozSinCVE(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	fecha := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(regexp.QuoteMeta("SELECT n.id")).
		WithArgs(3).
		WillReturnRows(pgxmock.NewRows(columnasNoticia).
			AddRow(noticiaFila("id-1", 1, "Sin CVE en el título", "https://example.com/nada", fecha)...))

	h := &NoticiasHandler{Pool: mock}
	req := httptest.NewRequest(http.MethodGet, "/api/noticias?limit=2", nil)
	rec := httptest.NewRecorder()
	h.Listar(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"voz":[]`) {
		t.Fatalf("voz debe ser arreglo vacío, no nulo:\n%s", rec.Body.String())
	}
	var resp noticiaVozResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if len(resp.Data) != 1 || resp.Data[0].ID != "id-1" || resp.Data[0].Voz == nil || len(resp.Data[0].Voz) != 0 {
		t.Fatalf("respuesta = %+v", resp)
	}
	if resp.NextCursor != nil {
		t.Fatalf("next_cursor = %v, quiero nil", *resp.NextCursor)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestNoticiasVozCVEEnTituloYURL(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()

	fecha := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(regexp.QuoteMeta("SELECT n.id")).
		WithArgs(2).
		WillReturnRows(pgxmock.NewRows(columnasNoticia).
			AddRow(noticiaFila("id-1", 1, "Falla grave cve-2026-93546 en Apache", "https://example.com/nota", fecha)...))

	esperarVozVacia(mock, []string{"CVE-2026-93546"})

	h := &NoticiasHandler{Pool: mock}
	req := httptest.NewRequest(http.MethodGet, "/api/noticias?limit=1", nil)
	rec := httptest.NewRecorder()
	h.Listar(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp noticiaVozResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if len(resp.Data) != 1 || resp.Data[0].ID != "id-1" {
		t.Fatalf("data = %+v", resp.Data)
	}
	if len(resp.Data[0].Voz) != 1 || resp.Data[0].Voz[0].CVE != "CVE-2026-93546" {
		t.Fatalf("voz = %+v", resp.Data[0].Voz)
	}
	if resp.Data[0].Titulo != "Falla grave cve-2026-93546 en Apache" || resp.Data[0].HnID != 1 || resp.Data[0].Fuente != "Hacker News" {
		t.Fatalf("campos previos alterados: %+v", resp.Data[0])
	}
	if resp.Data[0].Categorias == nil || len(resp.Data[0].Categorias) != 1 || resp.Data[0].Categorias[0] != "top" {
		t.Fatalf("categorias = %+v", resp.Data[0].Categorias)
	}
	if resp.NextCursor != nil {
		t.Fatalf("next_cursor = %v, quiero nil", *resp.NextCursor)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestNoticiasVozVariosCVEYURL(t *testing.T) {
	got := extraerCVEs("Impacto de CVE-2026-0001 y cve-2026-0003", "https://example.com/CVE-2026-0002?x=cve-2026-0001")
	want := []string{"CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0002"}
	if len(got) != len(want) {
		t.Fatalf("CVEs = %v, quiero %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("CVEs = %v, quiero %v", got, want)
		}
	}

	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()
	fecha := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(regexp.QuoteMeta("SELECT n.id")).
		WithArgs(2).
		WillReturnRows(pgxmock.NewRows(columnasNoticia).
			AddRow(noticiaFila("id-1", 1, "CVE-2026-0001 y CVE-2026-0003", "https://example.com/CVE-2026-0002", fecha)...))

	esperarVozVacia(mock, []string{"CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0002"})

	h := &NoticiasHandler{Pool: mock}
	rec := httptest.NewRecorder()
	h.Listar(rec, httptest.NewRequest(http.MethodGet, "/api/noticias?limit=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp noticiaVozResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if len(resp.Data[0].Voz) != 3 {
		t.Fatalf("voz = %+v", resp.Data[0].Voz)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestNoticiasVozPaginacionYFiltrosIntactos(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()
	fecha := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(regexp.QuoteMeta("SELECT n.id")).
		WithArgs("top", "Hacker News", 2).
		WillReturnRows(pgxmock.NewRows(columnasNoticia).
			AddRow(noticiaFila("id-1", 1, "CVE-2026-0001", "https://example.com/1", fecha)...).
			AddRow(noticiaFila("id-2", 2, "CVE-2026-0002", "https://example.com/2", fecha.Add(-time.Hour))...))
	esperarVozVacia(mock, []string{"CVE-2026-0001"})

	h := &NoticiasHandler{Pool: mock}
	rec := httptest.NewRecorder()
	h.Listar(rec, httptest.NewRequest(http.MethodGet, "/api/noticias?limit=1&tipo=top&fuente=Hacker+News", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp noticiaVozResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if len(resp.Data) != 1 || resp.NextCursor == nil {
		t.Fatalf("paginación alterada: data=%d next=%v", len(resp.Data), resp.NextCursor)
	}
	if len(resp.Data[0].Voz) != 1 {
		t.Fatalf("voz = %+v", resp.Data[0].Voz)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestNoticiasVozPostSinCambios(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()
	fecha := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	mock.ExpectBegin()
	mock.ExpectQuery(regexp.QuoteMeta("INSERT INTO noticias_hn")).
		WithArgs(int64(7), "CVE-2026-0001", "https://example.com", "", "", 0, "", (*time.Time)(nil)).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "hn_id", "titulo", "url", "contenido", "autor", "puntuacion",
			"fuente", "fecha_publicacion", "creado_en",
		}).AddRow("id-7", int64(7), "CVE-2026-0001", "https://example.com", "", "", 0, "", nil, fecha))
	mock.ExpectCommit()

	h := &NoticiasHandler{Pool: mock}
	req := httptest.NewRequest(http.MethodPost, "/api/noticias",
		strings.NewReader(`{"hn_id":7,"titulo":"CVE-2026-0001","url":"https://example.com"}`))
	rec := httptest.NewRecorder()
	h.Crear(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"voz"`) {
		t.Fatalf("POST no debe agregar voz: %s", rec.Body.String())
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func buscarAfirmacion(afirmaciones []voz.Afirmacion, clave voz.Clave) (voz.Afirmacion, bool) {
	for _, a := range afirmaciones {
		if a.Clave == clave {
			return a, true
		}
	}
	return voz.Afirmacion{}, false
}

func noticiaHN(fecha time.Time) models.Noticia {
	return models.Noticia{
		HnID: 1, Titulo: "CVE-2026-93546 apache", URL: "https://example.com/a",
		Fuente: "Hacker News", FechaPublicacion: &fecha, CreadoEn: fecha,
	}
}

func TestVozEvidenciaServidorCompleta(t *testing.T) {
	pub := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	scanned := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	score := 0.91
	meta := metadatosCVE{CVEID: "CVE-2026-93546", Severidad: "ALTA", Producto: "apache2"}
	hallazgos := []hallazgoCVE{{
		CVEID: "CVE-2026-93546", Host: "ci-web-01", Exposed: true,
		KEV: true, KEVAdded: "2025-05-01", EPSS: &score,
		FixedVersion: "2.4.67-1", ScannedAt: scanned,
	}}
	ev := construirEvidencia(meta, hallazgos, noticiaHN(pub), now, 48*time.Hour)
	interp := voz.Interpretar(ev)

	if interp.CVE != "CVE-2026-93546" || interp.Severidad != "ALTA" || interp.Producto != "apache2" {
		t.Fatalf("metadatos = %+v", interp)
	}
	casos := []struct {
		clave  voz.Clave
		estado voz.Estado
		tipo   voz.Tipo
		fuente string
		fecha  string
		valor  string
	}{
		{voz.ClaveExpuesto, voz.Si, voz.HechoLocal, "ultimo_escaneo", "2026-12-23", ""},
		{voz.ClaveActualizacion, voz.Si, voz.Hecho, "catalogo", "2026-12-23", "2.4.67-1"},
		{voz.ClaveKEV, voz.Si, voz.Oficial, "kev", "2026-12-23", "2025-05-01"},
		{voz.ClaveEPSS, voz.Si, voz.Senal, "epss", "2026-12-23", ""},
		{voz.ClaveMencionHN, voz.Si, voz.Comunidad, "hacker_news", "2026-12-19", ""},
	}
	for _, tc := range casos {
		a, ok := buscarAfirmacion(interp.Afirmaciones, tc.clave)
		if !ok {
			t.Fatalf("falta %s en %+v", tc.clave, interp.Afirmaciones)
		}
		if a.Estado != tc.estado || a.Tipo != tc.tipo || a.Fuente.Nombre != tc.fuente || a.Fuente.Fecha != tc.fecha {
			t.Fatalf("%s = %+v, quiero estado=%s tipo=%s fuente=%s fecha=%s",
				tc.clave, a, tc.estado, tc.tipo, tc.fuente, tc.fecha)
		}
		if tc.valor != "" && a.Valor != tc.valor {
			t.Fatalf("%s valor = %q, quiero %q", tc.clave, a.Valor, tc.valor)
		}
	}
	for _, a := range interp.Afirmaciones {
		if a.Clave == voz.ClaveAlertaCSIRT || a.Clave == voz.ClaveReferenciaProveedor {
			t.Fatalf("el servidor no debe emitir %s: %+v", a.Clave, a)
		}
	}
	if len(interp.Afirmaciones) != 5 {
		t.Fatalf("afirmaciones = %d, quiero 5: %+v", len(interp.Afirmaciones), interp.Afirmaciones)
	}
}

func TestVozEvidenciaServidorSinHallazgos(t *testing.T) {
	pub := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	ev := construirEvidencia(
		metadatosCVE{CVEID: "CVE-2026-93546", Severidad: "ALTA", Producto: "apache2"},
		nil, noticiaHN(pub), now, 24*time.Hour,
	)
	interp := voz.Interpretar(ev)
	for _, clave := range []voz.Clave{voz.ClaveExpuesto, voz.ClaveActualizacion, voz.ClaveKEV, voz.ClaveEPSS} {
		a, ok := buscarAfirmacion(interp.Afirmaciones, clave)
		if !ok || a.Estado != voz.SinDatos {
			t.Fatalf("%s sin hallazgos = %+v, quiero sin datos", clave, a)
		}
	}
	hn, ok := buscarAfirmacion(interp.Afirmaciones, voz.ClaveMencionHN)
	if !ok || hn.Estado != voz.Si || hn.Tipo != voz.Comunidad {
		t.Fatalf("mención HN = %+v", hn)
	}
}

func TestVozEvidenciaServidorEPSSAusenteYNegativos(t *testing.T) {
	pub := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	scanned := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	meta := metadatosCVE{CVEID: "CVE-2026-93546", Severidad: "ALTA", Producto: "apache2"}
	hallazgos := []hallazgoCVE{{
		CVEID: "CVE-2026-93546", Host: "ci-web-01", Exposed: false,
		KEV: false, EPSS: nil, FixedVersion: "", ScannedAt: scanned,
	}}
	interp := voz.Interpretar(construirEvidencia(meta, hallazgos, noticiaHN(pub), now, 48*time.Hour))

	casos := map[voz.Clave]voz.Estado{
		voz.ClaveExpuesto:      voz.No,
		voz.ClaveActualizacion: voz.SinDatos,
		voz.ClaveKEV:           voz.No,
		voz.ClaveEPSS:          voz.SinDatos,
		voz.ClaveMencionHN:     voz.Si,
	}
	for clave, want := range casos {
		a, ok := buscarAfirmacion(interp.Afirmaciones, clave)
		if !ok || a.Estado != want {
			t.Fatalf("%s = %+v, quiero %s", clave, a, want)
		}
	}
}

func TestVozFrescuraServidorMezclaHosts(t *testing.T) {
	pub := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	old := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	fresh := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	meta := metadatosCVE{CVEID: "CVE-2026-93546", Severidad: "ALTA", Producto: "apache2"}
	noticia := noticiaHN(pub)

	t.Run("positiva vigente gana", func(t *testing.T) {
		hallazgos := []hallazgoCVE{
			{CVEID: "CVE-2026-93546", Host: "viejo", Exposed: false, ScannedAt: old},
			{CVEID: "CVE-2026-93546", Host: "nuevo", Exposed: true, ScannedAt: fresh},
		}
		interp := voz.Interpretar(construirEvidencia(meta, hallazgos, noticia, now, 48*time.Hour))
		a, _ := buscarAfirmacion(interp.Afirmaciones, voz.ClaveExpuesto)
		if a.Estado != voz.Si || a.Fuente.Fecha != "2026-12-23" {
			t.Fatalf("expuesto = %+v, quiero sí vigente", a)
		}
	})

	t.Run("positiva antigua impide no", func(t *testing.T) {
		hallazgos := []hallazgoCVE{
			{CVEID: "CVE-2026-93546", Host: "viejo", Exposed: true, ScannedAt: old},
			{CVEID: "CVE-2026-93546", Host: "nuevo", Exposed: false, ScannedAt: fresh},
		}
		interp := voz.Interpretar(construirEvidencia(meta, hallazgos, noticia, now, 48*time.Hour))
		a, _ := buscarAfirmacion(interp.Afirmaciones, voz.ClaveExpuesto)
		if a.Estado != voz.DatoAntiguo || a.Fuente.Fecha != "2026-12-19" {
			t.Fatalf("expuesto = %+v, quiero dato antiguo con fecha del escaneo", a)
		}
	})

	t.Run("dato antiguo en actualización y EPSS ausente sin datos", func(t *testing.T) {
		hallazgos := []hallazgoCVE{{
			CVEID: "CVE-2026-93546", Host: "viejo", Exposed: true,
			FixedVersion: "2.4.67-1", EPSS: nil, ScannedAt: old,
		}}
		interp := voz.Interpretar(construirEvidencia(meta, hallazgos, noticia, now, 48*time.Hour))
		act, _ := buscarAfirmacion(interp.Afirmaciones, voz.ClaveActualizacion)
		if act.Estado != voz.DatoAntiguo || act.Fuente.Fecha != "2026-12-19" {
			t.Fatalf("actualización = %+v", act)
		}
		epss, _ := buscarAfirmacion(interp.Afirmaciones, voz.ClaveEPSS)
		if epss.Estado != voz.SinDatos {
			t.Fatalf("EPSS = %+v, quiero sin datos", epss)
		}
	})
}

func TestVozEvidenciaServidorEPSSObsoletoSinPuntaje(t *testing.T) {
	pub := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	old := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	meta := metadatosCVE{CVEID: "CVE-2026-93546", Severidad: "ALTA", Producto: "apache2"}
	noticia := noticiaHN(pub)

	t.Run("obsoleto sin EPSS no declara fuente vigente", func(t *testing.T) {
		hallazgos := []hallazgoCVE{{
			CVEID: "CVE-2026-93546", Host: "viejo", Exposed: false,
			EPSS: nil, ScannedAt: old,
		}}
		ev := construirEvidencia(meta, hallazgos, noticia, now, 48*time.Hour)
		if ev.EPSSFuente == voz.Vigente {
			t.Fatalf("EPSSFuente = %q, no debe declarar vigente sin evidencia", ev.EPSSFuente)
		}
		interp := voz.Interpretar(ev)
		epss, ok := buscarAfirmacion(interp.Afirmaciones, voz.ClaveEPSS)
		if !ok || epss.Estado != voz.SinDatos {
			t.Fatalf("EPSS = %+v, quiero sin datos", epss)
		}
	})

	t.Run("obsoleto con EPSS positivo sigue dato antiguo", func(t *testing.T) {
		score := 0.42
		hallazgos := []hallazgoCVE{{
			CVEID: "CVE-2026-93546", Host: "viejo", Exposed: false,
			EPSS: &score, ScannedAt: old,
		}}
		interp := voz.Interpretar(construirEvidencia(meta, hallazgos, noticia, now, 48*time.Hour))
		epss, ok := buscarAfirmacion(interp.Afirmaciones, voz.ClaveEPSS)
		if !ok || epss.Estado != voz.DatoAntiguo || epss.Fuente.Fecha != "2026-12-19" {
			t.Fatalf("EPSS = %+v, quiero dato antiguo con fecha del escaneo", epss)
		}
	})
}

func TestNoticiasVozFrescuraAPI(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	defer mock.Close()
	pub := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	old := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	fresh := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	mock.ExpectQuery(regexp.QuoteMeta("SELECT n.id")).
		WithArgs(2).
		WillReturnRows(pgxmock.NewRows(columnasNoticia).
			AddRow(noticiaFila("id-1", 1, "CVE-2026-0001 y CVE-2026-0002", "https://example.com/x", pub)...))
	mock.ExpectQuery(`FROM cves\s+WHERE cve_id = ANY\(\$1::text\[\]\)`).
		WithArgs([]string{"CVE-2026-0001", "CVE-2026-0002"}).
		WillReturnRows(pgxmock.NewRows(columnasMeta()).
			AddRow("CVE-2026-0001", "ALTA", "apache2").
			AddRow("CVE-2026-0002", "CRITICA", "openssl"))
	mock.ExpectQuery(`FROM findings f`).
		WithArgs([]string{"CVE-2026-0001", "CVE-2026-0002"}).
		WillReturnRows(pgxmock.NewRows(columnasHallazgo()).
			AddRow("CVE-2026-0001", "viejo", true, true, "2025-05-01", nil, "", old).
			AddRow("CVE-2026-0001", "nuevo", false, false, "", nil, nil, fresh).
			AddRow("CVE-2026-0002", "nuevo", true, false, "", 0.42, "1.2.3", fresh))

	h := &NoticiasHandler{
		Pool: mock, HostStaleAfter: 48 * time.Hour,
		Now: func() time.Time { return now },
	}
	rec := httptest.NewRecorder()
	h.Listar(rec, httptest.NewRequest(http.MethodGet, "/api/noticias?limit=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp noticiaVozResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if len(resp.Data) != 1 || len(resp.Data[0].Voz) != 2 {
		t.Fatalf("voz = %+v", resp.Data)
	}
	primera := resp.Data[0].Voz[0]
	if primera.CVE != "CVE-2026-0001" || primera.Severidad != "ALTA" || primera.Producto != "apache2" {
		t.Fatalf("primera = %+v", primera)
	}
	exp, _ := buscarAfirmacion(primera.Afirmaciones, voz.ClaveExpuesto)
	if exp.Estado != voz.DatoAntiguo || exp.Fuente.Fecha != "2026-12-19" {
		t.Fatalf("expuesto antigua = %+v", exp)
	}
	epss, _ := buscarAfirmacion(primera.Afirmaciones, voz.ClaveEPSS)
	if epss.Estado != voz.SinDatos {
		t.Fatalf("epss ausente = %+v", epss)
	}
	segunda := resp.Data[0].Voz[1]
	if segunda.CVE != "CVE-2026-0002" || segunda.Severidad != "CRITICA" || segunda.Producto != "openssl" {
		t.Fatalf("segunda = %+v", segunda)
	}
	exp, _ = buscarAfirmacion(segunda.Afirmaciones, voz.ClaveExpuesto)
	if exp.Estado != voz.Si || exp.Fuente.Fecha != "2026-12-23" {
		t.Fatalf("expuesto vigente = %+v", exp)
	}
	epss, _ = buscarAfirmacion(segunda.Afirmaciones, voz.ClaveEPSS)
	if epss.Estado != voz.Si || epss.Valor == "" {
		t.Fatalf("epss con puntaje = %+v", epss)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}
