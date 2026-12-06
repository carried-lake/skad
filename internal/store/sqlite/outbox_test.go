package sqlite_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/store"
	"github.com/fabian/api-noticias-y-cves/internal/store/sqlite"
)

func outboxEvent(key, channel string) store.OutboxEvent {
	return store.OutboxEvent{
		Key:       key,
		Kind:      store.EventAlerta,
		Channel:   channel,
		Payload:   []byte(`{"schema":"scanner.event/v1"}`),
		CreatedAt: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
	}
}

func TestEnqueueEventDedupe(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	first, err := s.EnqueueEvent(ctx, outboxEvent("alerta:a:1", "webhook"))
	if err != nil {
		t.Fatalf("EnqueueEvent: %v", err)
	}
	second, err := s.EnqueueEvent(ctx, outboxEvent("alerta:a:1", "webhook"))
	if err != nil {
		t.Fatalf("EnqueueEvent repetido: %v", err)
	}
	if first != second {
		t.Fatalf("ids = %d y %d, quiero el mismo", first, second)
	}

	pending, err := s.PendingEvents(ctx, 10)
	if err != nil {
		t.Fatalf("PendingEvents: %v", err)
	}
	if len(pending) != 1 {
		t.Fatalf("pendientes = %d, quiero 1", len(pending))
	}
}

func TestPendingEventsOrdenYLimite(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	for _, key := range []string{"alerta:a:1", "alerta:b:1", "alerta:c:1"} {
		if _, err := s.EnqueueEvent(ctx, outboxEvent(key, "webhook")); err != nil {
			t.Fatalf("EnqueueEvent(%s): %v", key, err)
		}
	}

	pending, err := s.PendingEvents(ctx, 2)
	if err != nil {
		t.Fatalf("PendingEvents: %v", err)
	}
	if len(pending) != 2 {
		t.Fatalf("pendientes = %d, quiero 2", len(pending))
	}
	if pending[0].Key != "alerta:a:1" || pending[1].Key != "alerta:b:1" {
		t.Fatalf("orden = %q, %q", pending[0].Key, pending[1].Key)
	}
}

func TestMarkEventDelivered(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	id, err := s.EnqueueEvent(ctx, outboxEvent("alerta:a:1", "webhook"))
	if err != nil {
		t.Fatalf("EnqueueEvent: %v", err)
	}
	if err := s.MarkEventDelivered(ctx, id, time.Now().UTC()); err != nil {
		t.Fatalf("MarkEventDelivered: %v", err)
	}
	pending, err := s.PendingEvents(ctx, 10)
	if err != nil {
		t.Fatalf("PendingEvents: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("pendientes = %+v, quiero 0", pending)
	}
}

func TestMarkEventFailedIncrementaIntentos(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	id, err := s.EnqueueEvent(ctx, outboxEvent("alerta:a:1", "webhook"))
	if err != nil {
		t.Fatalf("EnqueueEvent: %v", err)
	}
	now := time.Now().UTC()
	if err := s.MarkEventFailed(ctx, id, "estado 500", now); err != nil {
		t.Fatalf("MarkEventFailed: %v", err)
	}
	if err := s.MarkEventFailed(ctx, id, "sin ruta", now); err != nil {
		t.Fatalf("MarkEventFailed 2: %v", err)
	}

	pending, err := s.PendingEvents(ctx, 10)
	if err != nil {
		t.Fatalf("PendingEvents: %v", err)
	}
	if len(pending) != 1 {
		t.Fatalf("pendientes = %d, quiero 1", len(pending))
	}
	if pending[0].Attempts != 2 {
		t.Fatalf("intentos = %d, quiero 2", pending[0].Attempts)
	}
	if pending[0].LastError != "sin ruta" {
		t.Fatalf("último error = %q", pending[0].LastError)
	}
}

func TestOutboxPersisteAlReabrir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scans.db")
	ctx := context.Background()

	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	id, err := s.EnqueueEvent(ctx, outboxEvent("alerta:a:1", "webhook"))
	if err != nil {
		t.Fatalf("EnqueueEvent: %v", err)
	}
	if _, err := s.EnqueueEvent(ctx, outboxEvent("resumen:2026-12-06", "syslog")); err != nil {
		t.Fatalf("EnqueueEvent resumen: %v", err)
	}
	if err := s.MarkEventDelivered(ctx, id, time.Now().UTC()); err != nil {
		t.Fatalf("MarkEventDelivered: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("reabrir: %v", err)
	}
	defer reopened.Close()

	pending, err := reopened.PendingEvents(ctx, 10)
	if err != nil {
		t.Fatalf("PendingEvents: %v", err)
	}
	if len(pending) != 1 || pending[0].Key != "resumen:2026-12-06" {
		t.Fatalf("pendientes = %+v", pending)
	}
}
