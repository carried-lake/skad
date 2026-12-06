package watch

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/alert"
	"github.com/fabian/api-noticias-y-cves/internal/history"
	"github.com/fabian/api-noticias-y-cves/internal/inventory"
	"github.com/fabian/api-noticias-y-cves/internal/priority"
	"github.com/fabian/api-noticias-y-cves/internal/store"
	"github.com/fabian/api-noticias-y-cves/internal/store/sqlite"
)

type fakeTransport struct {
	name string
	sent []string
	err  error
}

func (f *fakeTransport) Name() string { return f.name }

func (f *fakeTransport) Send(_ context.Context, msg alert.Message) error {
	if f.err != nil {
		return f.err
	}
	f.sent = append(f.sent, string(msg.Body))
	return nil
}

func openWatchStore(t *testing.T) *sqlite.Store {
	t.Helper()
	local, err := sqlite.Open(filepath.Join(t.TempDir(), "scans.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { local.Close() })
	return local
}

func alertBundle() *inventory.Bundle {
	return &inventory.Bundle{
		Saved:  true,
		ScanID: 7,
		Diff: &history.Diff{
			HasPrevious: true,
			New: []history.Change{{
				Key: "cve:apache2:CVE-2026-0001", Kind: priority.KindCVE,
			}},
		},
		Priority: priority.Report{
			Actuar: []priority.Candidate{{
				Key: "cve:apache2:CVE-2026-0001", Kind: priority.KindCVE,
				CVEID: "CVE-2026-0001", Severity: "ALTA", Exposed: true, KEV: true,
			}},
			Revisar: []priority.Candidate{},
		},
		Sources: []store.Source{{Name: "trivy", UpdatedAt: time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)}},
	}
}

func TestCicloEncolaPorCanal(t *testing.T) {
	local := openWatchStore(t)
	webhook := &fakeTransport{name: "webhook"}
	syslog := &fakeTransport{name: "syslog"}
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.Local)

	result, err := RunCycle(context.Background(), Deps{
		Load:  func(context.Context) (*inventory.Bundle, error) { return alertBundle(), nil },
		Store: local, Channels: []alert.Transport{webhook, syslog},
		Now: func() time.Time { return now }, Host: "vm-scan-01",
		MaxDeliveries: 10, SummaryHour: 23,
	})
	if err != nil {
		t.Fatalf("RunCycle: %v", err)
	}
	if result.Alerts != 1 || result.Enqueued != 2 {
		t.Fatalf("resultado = %+v", result)
	}
	if len(webhook.sent) != 1 || len(syslog.sent) != 1 {
		t.Fatalf("envíos = %d/%d", len(webhook.sent), len(syslog.sent))
	}
	pending, err := local.PendingEvents(context.Background(), 10)
	if err != nil {
		t.Fatalf("PendingEvents: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("pendientes = %+v", pending)
	}
}

func TestCicloNoAlertaSinGuardado(t *testing.T) {
	local := openWatchStore(t)
	bundle := alertBundle()
	bundle.Saved = false

	result, err := RunCycle(context.Background(), Deps{
		Load:  func(context.Context) (*inventory.Bundle, error) { return bundle, nil },
		Store: local, Channels: []alert.Transport{&fakeTransport{name: "webhook"}},
		Now: time.Now, MaxDeliveries: 10,
	})
	if !errors.Is(err, ErrSinEscaneo) {
		t.Fatalf("error = %v, quiero ErrSinEscaneo", err)
	}
	if result.Alerts != 0 || result.Enqueued != 0 {
		t.Fatalf("resultado = %+v", result)
	}
	pending, _ := local.PendingEvents(context.Background(), 10)
	if len(pending) != 0 {
		t.Fatalf("pendientes = %+v", pending)
	}
}

func TestCycleDosCorridasUnEvento(t *testing.T) {
	local := openWatchStore(t)
	webhook := &fakeTransport{name: "webhook"}
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.Local)
	deps := Deps{
		Store: local, Channels: []alert.Transport{webhook},
		Now: func() time.Time { return now }, Host: "vm-scan-01",
		MaxDeliveries: 10, SummaryHour: 23,
	}

	deps.Load = func(context.Context) (*inventory.Bundle, error) { return alertBundle(), nil }
	if _, err := RunCycle(context.Background(), deps); err != nil {
		t.Fatalf("ciclo 1: %v", err)
	}

	siguiente := alertBundle()
	siguiente.ScanID = 8
	siguiente.Diff = &history.Diff{HasPrevious: true}
	deps.Load = func(context.Context) (*inventory.Bundle, error) { return siguiente, nil }
	if _, err := RunCycle(context.Background(), deps); err != nil {
		t.Fatalf("ciclo 2: %v", err)
	}

	if len(webhook.sent) != 1 {
		t.Fatalf("envíos = %d, quiero 1", len(webhook.sent))
	}
}

func TestDrainReintentaPendiente(t *testing.T) {
	local := openWatchStore(t)
	ctx := context.Background()
	payload := []byte(`{"schema":"scanner.event/v1"}`)
	if _, err := local.EnqueueEvent(ctx, store.OutboxEvent{
		Key: "alerta:a:1", Kind: store.EventAlerta, Channel: "webhook",
		Payload: payload, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("EnqueueEvent: %v", err)
	}

	caido := &fakeTransport{name: "webhook", err: errors.New("estado 500")}
	delivered, failed, pending, err := Drain(ctx, local, []alert.Transport{caido}, 10)
	if err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if delivered != 0 || failed != 1 || pending != 1 {
		t.Fatalf("resultado = %d/%d/%d", delivered, failed, pending)
	}

	sano := &fakeTransport{name: "webhook"}
	delivered, failed, pending, err = Drain(ctx, local, []alert.Transport{sano}, 10)
	if err != nil {
		t.Fatalf("Drain 2: %v", err)
	}
	if delivered != 1 || failed != 0 || pending != 0 {
		t.Fatalf("resultado 2 = %d/%d/%d", delivered, failed, pending)
	}
	if len(sano.sent) != 1 {
		t.Fatalf("envíos = %d", len(sano.sent))
	}
}

func TestDrainUnCanalCaidoNoBloqueaAlOtro(t *testing.T) {
	local := openWatchStore(t)
	ctx := context.Background()
	for _, channel := range []string{"webhook", "syslog"} {
		if _, err := local.EnqueueEvent(ctx, store.OutboxEvent{
			Key: "alerta:a:1", Kind: store.EventAlerta, Channel: channel,
			Payload: []byte(`{}`), CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("EnqueueEvent(%s): %v", channel, err)
		}
	}

	webhook := &fakeTransport{name: "webhook", err: errors.New("sin ruta")}
	syslog := &fakeTransport{name: "syslog"}
	delivered, failed, pending, err := Drain(ctx, local,
		[]alert.Transport{webhook, syslog}, 10)
	if err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if delivered != 1 || failed != 1 || pending != 1 {
		t.Fatalf("resultado = %d/%d/%d", delivered, failed, pending)
	}
	if len(syslog.sent) != 1 {
		t.Fatalf("syslog recibió %d", len(syslog.sent))
	}
}
