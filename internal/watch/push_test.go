package watch

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fabian/skad/internal/alert"
	"github.com/fabian/skad/internal/inventory"
)

func TestRunCyclePush(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.Local)

	t.Run("push exitoso después de entregar outbox", func(t *testing.T) {
		local := openWatchStore(t)
		var order []string
		transport := &transportWithOrder{name: "webhook", order: &order}
		pushCalls := 0
		result, err := RunCycle(context.Background(), Deps{
			Load: func(context.Context) (*inventory.Bundle, error) {
				return alertBundle(), nil
			},
			Store: local, Channels: []alert.Transport{transport},
			Now: func() time.Time { return now }, Host: "vm-scan-01",
			MaxDeliveries: 10, SummaryHour: 23,
			Push: func(_ context.Context, bundle *inventory.Bundle) error {
				pushCalls++
				order = append(order, "push")
				if bundle == nil || bundle.ScanID != 7 {
					t.Fatalf("bundle inesperado: %+v", bundle)
				}
				return nil
			},
		})
		if err != nil {
			t.Fatalf("RunCycle: %v", err)
		}
		if result.PushErr != nil {
			t.Fatalf("PushErr = %v", result.PushErr)
		}
		if pushCalls != 1 {
			t.Fatalf("pushCalls = %d, quiero 1", pushCalls)
		}
		if len(order) != 2 || order[0] != "send" || order[1] != "push" {
			t.Fatalf("orden = %v, quiero send antes de push", order)
		}
		pending, err := local.PendingEvents(context.Background(), 10)
		if err != nil || len(pending) != 0 {
			t.Fatalf("pendientes = %+v, err = %v", pending, err)
		}
	})

	t.Run("fallo de push queda en resultado y reintenta", func(t *testing.T) {
		local := openWatchStore(t)
		transport := &fakeTransport{name: "webhook"}
		fallo := errors.New("servidor caído")
		calls := 0
		deps := Deps{
			Load: func(context.Context) (*inventory.Bundle, error) {
				return alertBundle(), nil
			},
			Store: local, Channels: []alert.Transport{transport},
			Now: func() time.Time { return now }, Host: "vm-scan-01",
			MaxDeliveries: 10, SummaryHour: 23,
			Push: func(context.Context, *inventory.Bundle) error {
				calls++
				return fallo
			},
		}
		for i := 0; i < 2; i++ {
			result, err := RunCycle(context.Background(), deps)
			if err != nil {
				t.Fatalf("ciclo %d devolvió error: %v", i+1, err)
			}
			if !errors.Is(result.PushErr, fallo) {
				t.Fatalf("ciclo %d PushErr = %v, quiero %v", i+1, result.PushErr, fallo)
			}
		}
		if calls != 2 {
			t.Fatalf("push intentos = %d, quiero 2", calls)
		}
		if len(transport.sent) != 1 {
			t.Fatalf("alertas entregadas = %d, quiero 1 sin alterar outbox", len(transport.sent))
		}
	})

	t.Run("sin Push no intenta enviar", func(t *testing.T) {
		local := openWatchStore(t)
		result, err := RunCycle(context.Background(), Deps{
			Load: func(context.Context) (*inventory.Bundle, error) {
				return alertBundle(), nil
			},
			Store: local, Channels: []alert.Transport{&fakeTransport{name: "webhook"}},
			Now: func() time.Time { return now }, Host: "vm-scan-01",
			MaxDeliveries: 10, SummaryHour: 23,
		})
		if err != nil || result.PushErr != nil {
			t.Fatalf("resultado = %+v, err = %v", result, err)
		}
	})

	t.Run("guardado fallido no envía", func(t *testing.T) {
		local := openWatchStore(t)
		bundle := alertBundle()
		bundle.Saved = false
		calls := 0
		_, err := RunCycle(context.Background(), Deps{
			Load: func(context.Context) (*inventory.Bundle, error) {
				return bundle, nil
			},
			Store: local, Channels: []alert.Transport{&fakeTransport{name: "webhook"}},
			Now: func() time.Time { return now }, Host: "vm-scan-01",
			MaxDeliveries: 10, SummaryHour: 23,
			Push: func(context.Context, *inventory.Bundle) error {
				calls++
				return nil
			},
		})
		if !errors.Is(err, ErrSinEscaneo) {
			t.Fatalf("err = %v, quiero ErrSinEscaneo", err)
		}
		if calls != 0 {
			t.Fatalf("push calls = %d, quiero 0", calls)
		}
	})
}

type transportWithOrder struct {
	name  string
	order *[]string
}

func (t *transportWithOrder) Name() string { return t.name }

func (t *transportWithOrder) Send(_ context.Context, _ alert.Message) error {
	*t.order = append(*t.order, "send")
	return nil
}
