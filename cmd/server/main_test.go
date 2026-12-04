package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/handlers"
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
	registrarPanel(mux, false, nil)

	for _, ruta := range []string{"/", "/watchlist", "/cves/CVE-2024-1", "/panel/sync"} {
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
	registrarPanel(mux, true, panel)

	casos := []struct {
		metodo string
		ruta   string
		patron string
	}{
		{http.MethodGet, "/", "GET /{$}"},
		{http.MethodPost, "/watchlist", "POST /watchlist"},
		{http.MethodGet, "/watchlist/uuid-1/delete", "GET /watchlist/{id}/delete"},
		{http.MethodPost, "/watchlist/uuid-1/delete", "POST /watchlist/{id}/delete"},
		{http.MethodGet, "/cves/CVE-2024-1", "GET /cves/{cve_id}"},
		{http.MethodPost, "/panel/sync", "POST /panel/sync"},
		{http.MethodGet, "/static/panel.css", "GET /static/panel.css"},
	}
	for _, caso := range casos {
		_, patron := mux.Handler(httptest.NewRequest(caso.metodo, caso.ruta, nil))
		if patron != caso.patron {
			t.Fatalf("%s %s => %q, esperado %q", caso.metodo, caso.ruta, patron, caso.patron)
		}
	}
}
