package handlers

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/watchlist"
)

func TestScanHub(t *testing.T) {
	hub := NewScanHub()
	ch1, cancel1 := hub.Subscribe()
	defer cancel1()
	ch2, cancel2 := hub.Subscribe()
	defer cancel2()

	hub.Publish("ci-web-01")
	for i, ch := range []<-chan string{ch1, ch2} {
		select {
		case got := <-ch:
			if got != "ci-web-01" {
				t.Fatalf("suscriptor %d recibió %q", i, got)
			}
		case <-time.After(time.Second):
			t.Fatalf("suscriptor %d no recibió el evento", i)
		}
	}

	// Un suscriptor lento no bloquea la publicación y conserva el primer aviso.
	hub.Publish("ci-web-01")
	hub.Publish("ci-web-02")
	select {
	case got := <-ch1:
		if got != "ci-web-01" {
			t.Fatalf("aviso bufferizado = %q, quiero ci-web-01", got)
		}
	case <-time.After(time.Second):
		t.Fatal("Publish bloqueó o perdió el aviso")
	}

	cancel1()
	if _, ok := <-ch1; ok {
		t.Fatal("el canal cancelado debía cerrarse")
	}
	hub.Publish("ci-web-03")
}

func TestScansHandlerOnScan(t *testing.T) {
	var hosts []string
	store := &fakeScanStore{result: ingest.Result{Host: "ci-web-01"}}
	handler := &ScansHandler{Store: store, OnScan: func(host string) { hosts = append(hosts, host) }}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(scanValido))
	handler.Ingest(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if len(hosts) != 1 || hosts[0] != "ci-web-01" {
		t.Fatalf("OnScan = %v", hosts)
	}

	store.err = errors.New("fallo")
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(scanValido))
	handler.Ingest(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("la ingesta con error no debía ser exitosa")
	}
	if len(hosts) != 1 {
		t.Fatalf("OnScan se llamó tras error: %v", hosts)
	}
}

func TestPanelLiveScriptYLayout(t *testing.T) {
	panel := nuevoPanelTest(&fakePanelStore{matches: watchlist.MatchResult{}}, &fakePanelSyncer{})
	auth := NewPanelAuth(clavePanelTest, false)

	rec := httptest.NewRecorder()
	auth.Headers(panel.LiveScript)(rec, httptest.NewRequest(http.MethodGet, "/static/panel-live.js", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("script status = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Fatalf("script Content-Type = %q", got)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("script sin CSP esperada: %q", rec.Header().Get("Content-Security-Policy"))
	}
	script := rec.Body.String()
	for _, token := range []string{"EventSource", "/panel/events", "document.hidden", "activeElement", "visibilitychange", "setTimeout"} {
		if !strings.Contains(script, token) {
			t.Fatalf("script no contiene %q", token)
		}
	}

	home := httptest.NewRecorder()
	panel.Home(home, httptest.NewRequest(http.MethodGet, "/", nil))
	if strings.Count(home.Body.String(), `<script src="/static/panel-live.js" defer></script>`) != 1 {
		t.Fatalf("home no carga panel-live.js una sola vez")
	}

	login := httptest.NewRecorder()
	auth.Login(login, httptest.NewRequest(http.MethodGet, "/login", nil))
	if strings.Contains(login.Body.String(), "panel-live.js") {
		t.Fatal("el login no debe cargar panel-live.js")
	}
}

func TestPanelAuthProtectStream(t *testing.T) {
	auth := NewPanelAuth(clavePanelTest, false)
	called := false
	rec := httptest.NewRecorder()
	auth.ProtectStream(func(http.ResponseWriter, *http.Request) {
		called = true
	})(rec, httptest.NewRequest(http.MethodGet, "/panel/events", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("sin sesión status = %d, quiero 401", rec.Code)
	}
	if called {
		t.Fatal("no debe llamar al handler sin sesión")
	}
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("falta WWW-Authenticate")
	}

	token, _, err := auth.crearSesion()
	if err != nil {
		t.Fatalf("crearSesion: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/panel/events", nil)
	req.AddCookie(&http.Cookie{Name: panelCookieName, Value: token})
	rec = httptest.NewRecorder()
	auth.ProtectStream(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if sesionDeContexto(r) == nil {
			t.Fatal("la sesión no llegó al contexto")
		}
		w.WriteHeader(http.StatusOK)
	})(rec, req)
	if rec.Code != http.StatusOK || !called {
		t.Fatalf("con sesión status = %d, called = %v", rec.Code, called)
	}

	// Logout cierra el canal done de la sesión.
	auth.mu.Lock()
	sesion := auth.sessions[token]
	auth.mu.Unlock()
	auth.Logout(httptest.NewRecorder(), req)
	select {
	case <-sesion.done:
	case <-time.After(time.Second):
		t.Fatal("logout no cerró la sesión")
	}
}

func TestPanelSesionVencidaCierraDone(t *testing.T) {
	auth := NewPanelAuth(clavePanelTest, false)
	token, sesion, err := auth.crearSesion()
	if err != nil {
		t.Fatalf("crearSesion: %v", err)
	}
	auth.now = func() time.Time { return sesion.expires.Add(time.Second) }
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: panelCookieName, Value: token})
	auth.sesion(req)
	select {
	case <-sesion.done:
	default:
		t.Fatal("sesión vencida debía cerrar done")
	}
}

func TestPanelLivestream(t *testing.T) {
	auth := NewPanelAuth(clavePanelTest, false)
	hub := NewScanHub()
	live := &LiveHandler{Hub: hub, Heartbeat: 15 * time.Millisecond}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /panel/events", auth.ProtectStream(live.Events))
	server := httptest.NewServer(mux)
	defer server.Close()

	token, _, err := auth.crearSesion()
	if err != nil {
		t.Fatalf("crearSesion: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/panel/events", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: panelCookieName, Value: token})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /panel/events: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type = %q", ct)
	}

	lineas := make(chan string, 32)
	go func() {
		scanner := bufio.NewScanner(resp.Body)
		for scanner.Scan() {
			lineas <- scanner.Text()
		}
		close(lineas)
	}()

	eventoListo := make(chan struct{})
	go func() {
		hub.Publish("ci-web-01")
		close(eventoListo)
	}()

	timeout := time.After(2 * time.Second)
	sawPing, sawEvent, sawData := false, false, false
	for !(sawPing && sawEvent && sawData) {
		select {
		case linea, ok := <-lineas:
			if !ok {
				t.Fatal("el stream se cerró antes de recibir latido y evento")
			}
			switch {
			case linea == ": ping":
				sawPing = true
			case linea == "event: scan":
				sawEvent = true
			case strings.Contains(linea, `"host":"ci-web-01"`):
				sawData = true
			}
		case <-timeout:
			t.Fatalf("timeout esperando stream (ping=%v event=%v data=%v)", sawPing, sawEvent, sawData)
		}
	}
	<-eventoListo
	cancel()
}

func TestPanelLivestreamCierraConLogoutYExpira(t *testing.T) {
	for _, caso := range []struct {
		name string
		ttl  time.Duration
	}{
		{"logout", 12 * time.Hour},
		{"expira", 80 * time.Millisecond},
	} {
		t.Run(caso.name, func(t *testing.T) {
			auth := NewPanelAuth(clavePanelTest, false)
			auth.ttl = caso.ttl
			hub := NewScanHub()
			live := &LiveHandler{Hub: hub, Heartbeat: time.Hour}
			mux := http.NewServeMux()
			mux.HandleFunc("GET /panel/events", auth.ProtectStream(live.Events))
			server := httptest.NewServer(mux)
			defer server.Close()

			token, _, err := auth.crearSesion()
			if err != nil {
				t.Fatalf("crearSesion: %v", err)
			}
			req, err := http.NewRequest(http.MethodGet, server.URL+"/panel/events", nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.AddCookie(&http.Cookie{Name: panelCookieName, Value: token})
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("GET /panel/events: %v", err)
			}
			defer resp.Body.Close()

			lineas := make(chan string, 4)
			go func() {
				scanner := bufio.NewScanner(resp.Body)
				for scanner.Scan() {
					lineas <- scanner.Text()
				}
				close(lineas)
			}()

			if caso.name == "logout" {
				reqLogout := httptest.NewRequest(http.MethodPost, "/logout", nil)
				reqLogout.AddCookie(&http.Cookie{Name: panelCookieName, Value: token})
				auth.Logout(httptest.NewRecorder(), reqLogout)
			}

			timeout := time.After(2 * time.Second)
			for {
				select {
				case _, ok := <-lineas:
					if !ok {
						return
					}
				case <-timeout:
					t.Fatal("el stream no se cerró")
				}
			}
		})
	}
}
