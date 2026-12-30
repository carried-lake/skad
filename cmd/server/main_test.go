package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fabian/skad/internal/config"
	"github.com/fabian/skad/internal/handlers"
	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/triage"
	"github.com/fabian/skad/internal/watchlist"
)

func TestSchedulerDrenaSyncEnCurso(t *testing.T) {
	tickCtx, stopTicks := context.WithCancel(context.Background())
	defer stopTicks()

	iniciado := make(chan struct{})
	liberar := make(chan struct{})
	var llamadas atomic.Int32
	var g schedulerGroup

	g.start(tickCtx, context.Background(), "test", "1ms", func(context.Context) (int, error) {
		if llamadas.Add(1) == 1 {
			close(iniciado)
		}
		<-liberar
		return 1, nil
	})

	select {
	case <-iniciado:
	case <-time.After(2 * time.Second):
		t.Fatal("el scheduler no llegó a ejecutar el sync")
	}

	stopTicks()

	resultado := make(chan bool, 1)
	go func() { resultado <- g.wait(2 * time.Second) }()

	select {
	case <-resultado:
		t.Fatal("wait regresó con el sync todavía en curso")
	case <-time.After(50 * time.Millisecond):
	}

	close(liberar)

	select {
	case drenado := <-resultado:
		if !drenado {
			t.Fatal("wait agotó el timeout después de liberar el sync")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("wait no regresó después de liberar el sync")
	}

	if n := llamadas.Load(); n != 1 {
		t.Fatalf("sync ejecutado %d veces, esperado 1 tras cancelar los ticks", n)
	}
}

func TestSchedulerWaitAgotaTimeout(t *testing.T) {
	tickCtx, stopTicks := context.WithCancel(context.Background())
	defer stopTicks()

	iniciado := make(chan struct{})
	colgado := make(chan struct{})
	var g schedulerGroup

	g.start(tickCtx, context.Background(), "test", "1ms", func(context.Context) (int, error) {
		close(iniciado)
		<-colgado
		return 0, nil
	})

	select {
	case <-iniciado:
	case <-time.After(2 * time.Second):
		t.Fatal("el scheduler no llegó a ejecutar el sync")
	}

	stopTicks()

	if g.wait(50 * time.Millisecond) {
		t.Fatal("wait devolvió true con un sync colgado")
	}

	close(colgado)
	if !g.wait(2 * time.Second) {
		t.Fatal("wait no terminó después de liberar el sync")
	}
}

func TestSchedulerIntervaloInvalidoNoArranca(t *testing.T) {
	ctx := context.Background()
	var g schedulerGroup
	ejecutado := make(chan struct{}, 1)

	g.start(ctx, ctx, "test", "no-es-una-duracion", func(context.Context) (int, error) {
		ejecutado <- struct{}{}
		return 0, nil
	})

	if !g.wait(100 * time.Millisecond) {
		t.Fatal("wait bloqueó con un intervalo inválido")
	}
	select {
	case <-ejecutado:
		t.Fatal("el sync no debía ejecutarse con un intervalo inválido")
	default:
	}
}

func TestSchedulerCancelarRunCtxLiberaSyncColgado(t *testing.T) {
	tickCtx, stopTicks := context.WithCancel(context.Background())
	defer stopTicks()
	runCtx, cancelRuns := context.WithCancel(context.Background())
	defer cancelRuns()

	iniciado := make(chan struct{})
	var g schedulerGroup

	g.start(tickCtx, runCtx, "test", "1ms", func(c context.Context) (int, error) {
		close(iniciado)
		<-c.Done()
		return 0, c.Err()
	})

	select {
	case <-iniciado:
	case <-time.After(2 * time.Second):
		t.Fatal("el scheduler no llegó a ejecutar el sync")
	}

	stopTicks()
	if g.wait(50 * time.Millisecond) {
		t.Fatal("wait devolvió true con un sync que ignora la cancelación de ticks")
	}

	cancelRuns()
	if !g.wait(2 * time.Second) {
		t.Fatal("wait no terminó tras cancelar runCtx")
	}
}

func TestNewHTTPServerConfiguraTimeouts(t *testing.T) {
	srv := newHTTPServer("127.0.0.1:0", http.NewServeMux())

	if srv.ReadHeaderTimeout <= 0 {
		t.Fatal("ReadHeaderTimeout debe ser positivo para cortar clientes lentos")
	}
	if srv.ReadTimeout <= 0 {
		t.Fatal("ReadTimeout debe ser positivo")
	}
	if srv.WriteTimeout <= 0 {
		t.Fatal("WriteTimeout debe ser positivo")
	}
	if srv.IdleTimeout <= 0 {
		t.Fatal("IdleTimeout debe ser positivo")
	}
	// Los syncs manuales corren dentro del handler; el timeout de escritura
	// tiene que dejarlos terminar.
	if srv.WriteTimeout < time.Minute {
		t.Fatalf("WriteTimeout = %s, demasiado corto para los syncs", srv.WriteTimeout)
	}
	if srv.ReadHeaderTimeout >= srv.ReadTimeout {
		t.Fatalf("ReadHeaderTimeout (%s) debe ser menor que ReadTimeout (%s)", srv.ReadHeaderTimeout, srv.ReadTimeout)
	}
}

func TestParseDrainTimeout(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"vacio usa default", "", 10 * time.Second, false},
		{"duracion valida", "5s", 5 * time.Second, false},
		{"cero invalido", "0s", 0, true},
		{"negativo invalido", "-1s", 0, true},
		{"formato invalido", "diez segundos", 0, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseDrainTimeout(c.in)
			if c.wantErr {
				if err == nil {
					t.Fatalf("esperado error, obtenido %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			if got != c.want {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestPanelDesactivadoResponde404(t *testing.T) {
	mux := http.NewServeMux()
	registrarPanel(mux, false, nil, nil, nil)

	for _, ruta := range []string{"/", "/watchlist", "/cves/CVE-2024-1", "/panel/sync", "/maquinas", "/maquinas/ci-web-01"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ruta, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, esperado 404", ruta, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "PANEL_ENABLED=true") {
			t.Fatalf("%s no explica cómo activar el panel: %s", ruta, rec.Body.String())
		}
	}
}

func TestPanelActivoMontaRutas(t *testing.T) {
	mux := http.NewServeMux()
	panel := &handlers.PanelHandler{}
	auth := handlers.NewPanelAuth("clave-prueba", false)
	registrarPanel(mux, true, panel, auth, nil)

	casos := []struct {
		metodo string
		ruta   string
		patron string
	}{
		{http.MethodGet, "/login", "GET /login"},
		{http.MethodPost, "/login", "POST /login"},
		{http.MethodPost, "/logout", "POST /logout"},
		{http.MethodGet, "/", "GET /{$}"},
		{http.MethodGet, "/watchlist", "GET /watchlist"},
		{http.MethodPost, "/watchlist", "POST /watchlist"},
		{http.MethodGet, "/watchlist/uuid-1/delete", "GET /watchlist/{id}/delete"},
		{http.MethodPost, "/watchlist/uuid-1/delete", "POST /watchlist/{id}/delete"},
		{http.MethodGet, "/cves/CVE-2024-1", "GET /cves/{cve_id}"},
		{http.MethodGet, "/maquinas", "GET /maquinas"},
		{http.MethodGet, "/maquinas/ci-web-01", "GET /maquinas/{host}"},
		{http.MethodPost, "/panel/sync", "POST /panel/sync"},
		{http.MethodGet, "/panel/sync", "GET /panel/sync"},
		{http.MethodGet, "/static/panel.css", "GET /static/panel.css"},
		{http.MethodGet, "/static/mascota.css", "GET /static/mascota.css"},
		{http.MethodGet, "/static/ping/ping-isotipo.svg", "GET /static/ping/{archivo}"},
		{http.MethodGet, "/no-existe", "/"},
	}
	for _, caso := range casos {
		_, patron := mux.Handler(httptest.NewRequest(caso.metodo, caso.ruta, nil))
		if patron != caso.patron {
			t.Fatalf("%s %s => %q, esperado %q", caso.metodo, caso.ruta, patron, caso.patron)
		}
	}
}

func TestPanelRutasRequierenCredencial(t *testing.T) {
	mux := http.NewServeMux()
	panel := &handlers.PanelHandler{}
	auth := handlers.NewPanelAuth("clave-prueba", false)
	registrarPanel(mux, true, panel, auth, nil)

	for _, ruta := range []string{"/", "/watchlist", "/cves/CVE-2024-1", "/watchlist/uuid-1/delete",
		"/maquinas", "/maquinas/ci-web-01"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ruta, nil))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("GET %s status = %d, esperado 303", ruta, rec.Code)
		}
		if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/login?return_to=") {
			t.Fatalf("GET %s Location = %q", ruta, loc)
		}
	}

	for _, ruta := range []string{"/watchlist", "/panel/sync", "/logout"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, ruta, nil))
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
			t.Fatalf("POST %s status = %d, Location = %q", ruta, rec.Code, rec.Header().Get("Location"))
		}
	}

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `action="/login"`) {
		t.Fatalf("GET /login status = %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/panel.css", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /static/panel.css status = %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/mascota.css", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("GET /static/mascota.css status = %d, Content-Type = %q", rec.Code, rec.Header().Get("Content-Type"))
	}
}

func TestPanelPingAssetPublicoYSeguridad(t *testing.T) {
	mux := http.NewServeMux()
	panel := &handlers.PanelHandler{}
	auth := handlers.NewPanelAuth("clave-prueba", false)
	registrarPanel(mux, true, panel, auth, nil)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/ping/ping-isotipo.svg", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET ping-isotipo.svg sin sesión status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "image/svg+xml" {
		t.Fatalf("Content-Type = %q", got)
	}
	for _, header := range []string{
		"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options",
		"Referrer-Policy", "Cache-Control", "Permissions-Policy",
	} {
		if rec.Header().Get(header) == "" {
			t.Fatalf("falta header %s", header)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "img-src 'self'") {
		t.Fatalf("CSP = %q, falta img-src 'self'", csp)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/ping/desconocido.svg", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("asset desconocido status = %d, esperado 404", rec.Code)
	}
}

func TestPanelLiveScriptPublicoYCSP(t *testing.T) {
	mux := http.NewServeMux()
	panel := &handlers.PanelHandler{}
	auth := handlers.NewPanelAuth("clave-prueba", false)
	live := &handlers.LiveHandler{Hub: handlers.NewScanHub()}
	registrarPanel(mux, true, panel, auth, live)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/panel-live.js", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /static/panel-live.js sin sesión status = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	for _, header := range []string{
		"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options",
		"Referrer-Policy", "Cache-Control", "Permissions-Policy",
	} {
		if rec.Header().Get(header) == "" {
			t.Fatalf("falta header %s", header)
		}
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, parte := range []string{"script-src 'self'", "connect-src 'self'"} {
		if !strings.Contains(csp, parte) {
			t.Fatalf("CSP = %q, falta %q", csp, parte)
		}
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/panel/events", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /panel/events sin sesión status = %d, quiero 401", rec.Code)
	}
}

type fakeMuxPanelStore struct {
	created watchlist.ItemInput
	listErr error
}

func (f *fakeMuxPanelStore) List(context.Context) ([]watchlist.Item, error) {
	return nil, f.listErr
}

func (f *fakeMuxPanelStore) Create(_ context.Context, input watchlist.ItemInput) (watchlist.Item, error) {
	f.created = input
	return watchlist.Item{Label: input.Label}, nil
}

func (f *fakeMuxPanelStore) Delete(context.Context, string) error { return nil }

func (f *fakeMuxPanelStore) MatchesPanel(context.Context, watchlist.PanelFilter) (watchlist.MatchResult, error) {
	return watchlist.MatchResult{}, nil
}

func (f *fakeMuxPanelStore) DetalleCVE(context.Context, string) (watchlist.CVEDetalle, error) {
	return watchlist.CVEDetalle{}, nil
}

func (f *fakeMuxPanelStore) ContarMatchesEtiqueta(context.Context, string) (int, error) {
	return 0, nil
}

func (f *fakeMuxPanelStore) CoberturaCVEs(context.Context) (watchlist.Cobertura, error) {
	return watchlist.Cobertura{}, nil
}

func (f *fakeMuxPanelStore) UltimaSync(context.Context) (*watchlist.SyncRun, error) {
	return nil, nil
}

func (f *fakeMuxPanelStore) UltimosEscaneos(context.Context) ([]ingest.ScanSummary, error) {
	return nil, nil
}

func (f *fakeMuxPanelStore) FuentesHost(context.Context, string) ([]ingest.Source, error) {
	return nil, nil
}

func (f *fakeMuxPanelStore) DetalleMaquina(context.Context, string) (ingest.ScanDetail, error) {
	return ingest.ScanDetail{}, nil
}

func (f *fakeMuxPanelStore) HallazgosHost(context.Context, string) ([]ingest.Finding, error) {
	return nil, nil
}

func (f *fakeMuxPanelStore) TriageHost(context.Context, string) (map[string]triage.Entry, error) {
	return nil, nil
}

func (f *fakeMuxPanelStore) ActividadReciente(context.Context, int) ([]ingest.Actividad, error) {
	return nil, nil
}

type fakeScanIngestMux struct {
	err  error
	host string
}

func (f *fakeScanIngestMux) IngestScan(_ context.Context, payload ingest.Payload) (ingest.Result, error) {
	if f.err != nil {
		return ingest.Result{}, f.err
	}
	return ingest.Result{Host: payload.Host}, nil
}

func (f *fakeScanIngestMux) TouchHostSeen(context.Context, string) error { return nil }

func TestStatusRecorderUnwrap(t *testing.T) {
	base := httptest.NewRecorder()
	rec := &statusRecorder{ResponseWriter: base}
	if rec.Unwrap() != base {
		t.Fatal("statusRecorder.Unwrap no devuelve el writer envuelto")
	}
}

func TestRegistrarScansPublicaSoloAceptados(t *testing.T) {
	hub := handlers.NewScanHub()
	avisos, cancelar := hub.Subscribe()
	defer cancelar()

	store := &fakeScanIngestMux{}
	handler := &handlers.ScansHandler{Store: store, OnScan: hub.Publish}
	mux := http.NewServeMux()
	registrarScans(mux, "clave-agente", nil, handler.Ingest)

	enviar := func(body string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer clave-agente")
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	valido := `{"contract_version":2,"host":"ci-web-01","agent_id":"agent-1","scanned_at":"2026-12-30T12:00:00Z","services":[]}`

	if code := enviar(valido); code != http.StatusOK {
		t.Fatalf("escaneo válido status = %d", code)
	}
	select {
	case host := <-avisos:
		if host != "ci-web-01" {
			t.Fatalf("evento host = %q", host)
		}
	case <-time.After(time.Second):
		t.Fatal("no se publicó evento tras ingesta aceptada")
	}

	if code := enviar(`{}`); code != http.StatusBadRequest {
		t.Fatalf("contrato inválido status = %d", code)
	}
	select {
	case host := <-avisos:
		t.Fatalf("evento inesperado tras 400: %q", host)
	default:
	}

	store.err = ingest.ErrStale
	if code := enviar(valido); code != http.StatusConflict {
		t.Fatalf("conflicto status = %d", code)
	}
	select {
	case host := <-avisos:
		t.Fatalf("evento inesperado tras 409: %q", host)
	default:
	}
}

type pingerMetrics struct{ err error }

func (p pingerMetrics) Ping(context.Context) error { return p.err }

func TestMetricsHTTP(t *testing.T) {
	m := handlers.NewMetrics()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /maquinas/{host}", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	handler := conMetricas(mux, m)

	for _, ruta := range []string{"/health", "/maquinas/ci-web-01", "/no-existe/123", "/metrics"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ruta, nil))
	}

	var out strings.Builder
	if _, err := m.WriteTo(&out); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	s := out.String()
	for _, esperado := range []string{
		`skad_http_requests_total{method="GET",route="/health",status="200"} 1`,
		`skad_http_requests_total{method="GET",route="/maquinas/{host}",status="200"} 1`,
		`skad_http_requests_total{method="GET",route="other",status="404"} 1`,
		`skad_http_request_duration_seconds_count{route="/health"} 1`,
	} {
		if !strings.Contains(s, esperado) {
			t.Fatalf("falta %q en métricas:\n%s", esperado, s)
		}
	}
	if strings.Contains(s, "ci-web-01") {
		t.Fatalf("la métrica filtró el host crudo:\n%s", s)
	}
	if strings.Contains(s, `route="/metrics"`) || strings.Contains(s, `route="/no-existe/123"`) {
		t.Fatalf("ruta cruda o /metrics contabilizada:\n%s", s)
	}
}

func TestMetricsIngestaAutenticada(t *testing.T) {
	m := handlers.NewMetrics()
	store := &fakeScanIngestMux{}
	handler := &handlers.ScansHandler{Store: store}
	mux := http.NewServeMux()
	registrarScans(mux, "clave-agente", nil, instrumentarIngesta(m, handler.Ingest))

	enviar := func(body, auth string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	valido := `{"contract_version":2,"host":"ci-web-01","agent_id":"agent-1","scanned_at":"2026-12-30T12:00:00Z","services":[]}`
	if code := enviar(valido, "clave-agente"); code != http.StatusOK {
		t.Fatalf("aceptado status = %d", code)
	}
	if code := enviar(`{}`, "clave-agente"); code != http.StatusBadRequest {
		t.Fatalf("rechazado status = %d", code)
	}
	if code := enviar(valido, ""); code != http.StatusUnauthorized {
		t.Fatalf("sin auth status = %d", code)
	}

	var out strings.Builder
	if _, err := m.WriteTo(&out); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	s := out.String()
	if !strings.Contains(s, `skad_scans_ingested_total{result="accepted"} 1`) ||
		!strings.Contains(s, `skad_scans_ingested_total{result="rejected"} 1`) {
		t.Fatalf("contadores de ingesta inesperados:\n%s", s)
	}
}

func TestMetricsHealth(t *testing.T) {
	m := handlers.NewMetrics()
	h := &handlers.HealthHandler{Pool: pingerMetrics{}, OnPing: m.ObserveHealth}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health ok status = %d", rec.Code)
	}

	var out strings.Builder
	if _, err := m.WriteTo(&out); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if !strings.Contains(out.String(), "skad_health_db_up 1") {
		t.Fatalf("gauge up no reflejó éxito:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "skad_health_db_ping_seconds ") {
		t.Fatalf("falta gauge de duración:\n%s", out.String())
	}

	h.Pool = pingerMetrics{err: errors.New("base caída")}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("health caído status = %d", rec.Code)
	}
	out.Reset()
	if _, err := m.WriteTo(&out); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if !strings.Contains(out.String(), "skad_health_db_up 0") {
		t.Fatalf("gauge up no reflejó fallo:\n%s", out.String())
	}
}

func TestPanelFlujoLoginCSRFYLogout(t *testing.T) {
	store := &fakeMuxPanelStore{}
	mux := http.NewServeMux()
	panel := handlers.NewPanelHandler(store, nil, time.UTC, nil, 0)
	auth := handlers.NewPanelAuth("clave-prueba", false)
	registrarPanel(mux, true, panel, auth, nil)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
		t.Fatalf("sin sesión: status = %d, Location = %q", rec.Code, rec.Header().Get("Location"))
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login",
		strings.NewReader(url.Values{"clave": {"mala"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("login malo: status = %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(url.Values{
		"clave": {"clave-prueba"}, "return_to": {"/"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("login bueno: status = %d, Location = %q", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %d, esperado 1", len(cookies))
	}
	cookie := cookies[0]

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("home autenticado: status = %d: %s", rec.Code, rec.Body.String())
	}
	for _, header := range []string{"Content-Security-Policy", "X-Frame-Options", "Referrer-Policy"} {
		if rec.Header().Get(header) == "" {
			t.Fatalf("falta header %s", header)
		}
	}
	coincidencia := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(rec.Body.String())
	if len(coincidencia) != 2 {
		t.Fatalf("no se encontró csrf_token en el HTML")
	}
	csrf := coincidencia[1]

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/watchlist",
		strings.NewReader(url.Values{"label": {"php"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST sin CSRF: status = %d", rec.Code)
	}
	if store.created.Label != "" {
		t.Fatal("el POST sin CSRF no debe crear el ítem")
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/watchlist", strings.NewReader(url.Values{
		"label": {"php"}, "csrf_token": {csrf}, "return_to": {"/"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || store.created.Label != "php" {
		t.Fatalf("POST con CSRF: status = %d, creado = %q", rec.Code, store.created.Label)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/logout",
		strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("logout: status = %d, Location = %q", rec.Code, rec.Header().Get("Location"))
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("cookie tras logout: status = %d", rec.Code)
	}
}

func TestDetalleTecnicoSegunServerBind(t *testing.T) {
	casos := []struct {
		bind    string
		mostrar bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"localhost", true},
		{"", false},
		{"0.0.0.0", false},
	}
	for _, caso := range casos {
		t.Run("bind="+caso.bind, func(t *testing.T) {
			store := &fakeMuxPanelStore{listErr: errors.New("secreto-servidor")}
			panel := nuevoPanelHandler(store, nil, &config.Config{Timezone: time.UTC, ServerBind: caso.bind})
			rec := httptest.NewRecorder()
			panel.Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d", rec.Code)
			}
			cuerpo := rec.Body.String()
			if caso.mostrar {
				if !strings.Contains(cuerpo, "secreto-servidor") || !strings.Contains(cuerpo, "Detalle técnico") {
					t.Fatalf("bind %q debía mostrar detalle: %s", caso.bind, cuerpo)
				}
			} else if strings.Contains(cuerpo, "secreto-servidor") || strings.Contains(cuerpo, "Detalle técnico") {
				t.Fatalf("bind %q no debía mostrar detalle: %s", caso.bind, cuerpo)
			}
		})
	}
}
