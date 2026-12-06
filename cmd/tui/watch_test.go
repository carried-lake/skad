package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/watch"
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
			return watch.Result{}, errors.New("Trivy falló")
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
