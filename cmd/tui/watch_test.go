package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/scanpush"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/triage"
	"github.com/fabian/skad/internal/watch"
)

func TestWatchFlagsPisanEntorno(t *testing.T) {
	getenv := func(key string) string {
		switch key {
		case "WATCH_INTERVAL":
			return "2h"
		case "WATCH_WEBHOOK_URL":
			return "http://127.0.0.1:9000/hook"
		default:
			return ""
		}
	}
	var errOut bytes.Buffer
	opts, code := parseWatchOptions([]string{"--interval", "30m"}, getenv, &errOut)
	if code != 0 {
		t.Fatalf("código = %d, stderr = %s", code, errOut.String())
	}
	if opts.Config.Interval != 30*time.Minute {
		t.Fatalf("intervalo = %s, quiero 30m", opts.Config.Interval)
	}
	if opts.Config.WebhookURL != "http://127.0.0.1:9000/hook" {
		t.Fatalf("webhook = %q", opts.Config.WebhookURL)
	}
}

func TestWatchSinCanal(t *testing.T) {
	var errOut bytes.Buffer
	opts, code := parseWatchOptions(nil, func(string) string { return "" }, &errOut)
	if code != 1 {
		t.Fatalf("código = %d, quiero 1", code)
	}
	if opts.Config.WebhookURL != "" {
		t.Fatalf("opciones = %+v", opts)
	}
	if !strings.Contains(errOut.String(), "canal") && !strings.Contains(errOut.String(), "WATCH_") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func TestWatchConfigInvalida(t *testing.T) {
	var errOut bytes.Buffer
	_, code := parseWatchOptions([]string{
		"--summary-hour", "24", "--webhook", "http://127.0.0.1:9000/hook",
	}, func(string) string { return "" }, &errOut)
	if code != 1 {
		t.Fatalf("código = %d, quiero 1", code)
	}
	if !strings.Contains(errOut.String(), "WATCH_SUMMARY_HOUR") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func TestWatchOnce(t *testing.T) {
	var errOut bytes.Buffer
	opts, code := parseWatchOptions([]string{
		"--once", "--webhook", "http://127.0.0.1:9000/hook",
	}, func(string) string { return "" }, &errOut)
	if code != 0 || !opts.Once {
		t.Fatalf("código = %d, once = %v, stderr = %s", code, opts.Once, errOut.String())
	}
}

func TestWatchCiclos(t *testing.T) {
	tickCtx, cancelTicks := context.WithCancel(context.Background())
	defer cancelTicks()
	tick := make(chan time.Time)
	calls := make(chan int, 10)
	var count int
	run := func(context.Context) (watch.Result, error) {
		count++
		calls <- count
		return watch.Result{}, nil
	}

	wg := runCycles(tickCtx, context.Background(), false, tick, run, nil)
	if got := waitCall(t, calls); got != 1 {
		t.Fatalf("primer ciclo = %d", got)
	}
	tick <- time.Now()
	if got := waitCall(t, calls); got != 2 {
		t.Fatalf("segundo ciclo = %d", got)
	}
	tick <- time.Now()
	if got := waitCall(t, calls); got != 3 {
		t.Fatalf("tercer ciclo = %d", got)
	}

	cancelTicks()
	waitGroup(t, wg)
}

func TestWatchErrorNoMataElLoop(t *testing.T) {
	tickCtx, cancelTicks := context.WithCancel(context.Background())
	defer cancelTicks()
	tick := make(chan time.Time)
	calls := make(chan int, 10)
	var count int
	run := func(context.Context) (watch.Result, error) {
		count++
		calls <- count
		if count == 1 {
			return watch.Result{}, errors.New("OSV falló")
		}
		return watch.Result{}, nil
	}

	wg := runCycles(tickCtx, context.Background(), false, tick, run, nil)
	waitCall(t, calls)
	tick <- time.Now()
	if got := waitCall(t, calls); got != 2 {
		t.Fatalf("segundo ciclo = %d", got)
	}
	cancelTicks()
	waitGroup(t, wg)
}

func TestWatchOnceUnSoloCiclo(t *testing.T) {
	calls := 0
	run := func(context.Context) (watch.Result, error) {
		calls++
		return watch.Result{}, nil
	}
	wg := runCycles(context.Background(), context.Background(), true, nil, run, nil)
	waitGroup(t, wg)
	if calls != 1 {
		t.Fatalf("ciclos = %d, quiero 1", calls)
	}
}

func TestWatchEsperaCicloEnCurso(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	run := func(context.Context) (watch.Result, error) {
		close(started)
		<-release
		return watch.Result{}, nil
	}
	wg := runCycles(context.Background(), context.Background(), true, nil, run, nil)
	<-started

	waitDone := make(chan bool, 1)
	go func() { waitDone <- waitCycles(wg, time.Second, nil) }()
	select {
	case <-waitDone:
		t.Fatal("waitCycles volvió antes de liberar el ciclo")
	case <-time.After(20 * time.Millisecond):
	}

	close(release)
	select {
	case ok := <-waitDone:
		if !ok {
			t.Fatal("waitCycles devolvió false con el ciclo terminado")
		}
	case <-time.After(time.Second):
		t.Fatal("waitCycles no volvió")
	}
}

func TestWatchTimeoutCancelaCiclo(t *testing.T) {
	runCtx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	run := func(ctx context.Context) (watch.Result, error) {
		close(started)
		<-ctx.Done()
		return watch.Result{}, ctx.Err()
	}
	wg := runCycles(context.Background(), runCtx, true, nil, run, nil)
	<-started

	if waitCycles(wg, 20*time.Millisecond, cancel) {
		t.Fatal("waitCycles devolvió true con un ciclo colgado")
	}
	select {
	case <-runCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("el ciclo no recibió la cancelación")
	}
}

func waitCall(t *testing.T, calls <-chan int) int {
	t.Helper()
	select {
	case value := <-calls:
		return value
	case <-time.After(2 * time.Second):
		t.Fatal("no llegó el ciclo")
		return 0
	}
}

func waitGroup(t *testing.T, wg *sync.WaitGroup) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("el loop no terminó")
	}
}

func TestWatchPushConfig(t *testing.T) {
	baseEnv := map[string]string{
		"WATCH_WEBHOOK_URL": "http://127.0.0.1:9000/hook",
		"SKAD_SERVER_URL":   "https://skad.example.test",
		"SKAD_API_KEY":      "token-agente",
	}
	getenv := func(values map[string]string) func(string) string {
		return func(key string) string { return values[key] }
	}

	t.Run("flag host gana a SKAD_HOST", func(t *testing.T) {
		env := map[string]string{}
		for k, v := range baseEnv {
			env[k] = v
		}
		env["SKAD_HOST"] = "host-viejo"
		var errOut bytes.Buffer
		opts, code := parseWatchOptions([]string{"--host", "ci-web-01"},
			getenv(env), &errOut)
		if code != 0 {
			t.Fatalf("código = %d, stderr = %s", code, errOut.String())
		}
		if opts.Host != "ci-web-01" || !opts.Push.Enabled ||
			opts.Push.Host != "ci-web-01" ||
			opts.Push.BaseURL != "https://skad.example.test" ||
			opts.Push.Token != "token-agente" {
			t.Fatalf("opciones = %+v, push = %+v", opts, opts.Push)
		}
	})

	t.Run("URL configurada exige host explícito", func(t *testing.T) {
		var errOut bytes.Buffer
		_, code := parseWatchOptions(nil, getenv(baseEnv), &errOut)
		if code != 1 {
			t.Fatalf("código = %d, quiero 1", code)
		}
		if !strings.Contains(errOut.String(), "host") {
			t.Fatalf("stderr = %q, quiero que nombre host", errOut.String())
		}
	})

	t.Run("SKAD_HOST sirve sin flag", func(t *testing.T) {
		env := map[string]string{}
		for k, v := range baseEnv {
			env[k] = v
		}
		env["SKAD_HOST"] = "ci-db-01"
		var errOut bytes.Buffer
		opts, code := parseWatchOptions(nil, getenv(env), &errOut)
		if code != 0 {
			t.Fatalf("código = %d, stderr = %s", code, errOut.String())
		}
		if opts.Host != "ci-db-01" || opts.Push.Host != "ci-db-01" {
			t.Fatalf("host = %q, push = %+v", opts.Host, opts.Push)
		}
	})

	t.Run("sin URL queda sin push y sin host forzado", func(t *testing.T) {
		env := map[string]string{"WATCH_WEBHOOK_URL": "http://127.0.0.1:9000/hook"}
		var errOut bytes.Buffer
		opts, code := parseWatchOptions(nil, getenv(env), &errOut)
		if code != 0 {
			t.Fatalf("código = %d, stderr = %s", code, errOut.String())
		}
		if opts.Push.Enabled || opts.Host != "" {
			t.Fatalf("opciones = %+v", opts)
		}
	})

	t.Run("push cableado usa cliente con config validada", func(t *testing.T) {
		var gotPath, gotAuth string
		var gotBody map[string]any
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotAuth = r.Header.Get("Authorization")
			json.NewDecoder(r.Body).Decode(&gotBody)
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"host":"ci-web-01","services":0,"mapped":0,"unmapped":0,"replaced":0}`))
		}))
		defer server.Close()
		cfg := scanpush.Config{
			Enabled: true, BaseURL: server.URL, Token: "token-agente", Host: "ci-web-01",
		}
		bundle := &inventory.Bundle{
			Host:    "ci-web-01",
			AgentID: "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		}
		states := map[string]store.TriageEntry{
			"exposure:telnet:tcp/23": {Key: "exposure:telnet:tcp/23", State: triage.RiesgoAceptado,
				Note: "red interna", UpdatedAt: time.Date(2026, 12, 6, 17, 0, 0, 0, time.UTC)},
		}
		if err := newPushFunc(cfg)(context.Background(), bundle, states); err != nil {
			t.Fatalf("push: %v", err)
		}
		if gotPath != "/api/scans" || gotAuth != "Bearer token-agente" {
			t.Fatalf("path = %q, auth = %q", gotPath, gotAuth)
		}
		raw, _ := json.Marshal(gotBody["triage"])
		if !strings.Contains(string(raw), `"key":"exposure:telnet:tcp/23"`) ||
			!strings.Contains(string(raw), `"state":"riesgo_aceptado"`) {
			t.Fatalf("triage en payload = %s", raw)
		}
	})
}
