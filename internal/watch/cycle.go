package watch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/fabian/skad/internal/alert"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/store"
)

// ErrSinEscaneo indica que el ciclo no puede avisar porque el escaneo no se
// persistió.
var ErrSinEscaneo = errors.New("watch: el escaneo no se guardó")

// Deps reúne lo que un ciclo necesita para correr sin estado global.
type Deps struct {
	Load          func(context.Context) (*inventory.Bundle, error)
	Store         store.Store
	Channels      []alert.Transport
	Now           func() time.Time
	Host          string
	MaxDeliveries int
	SummaryHour   int
	Push          func(context.Context, *inventory.Bundle, map[string]store.TriageEntry) error
}

// Result resume lo que hizo un ciclo.
type Result struct {
	ScanID    int64
	Alerts    int
	Enqueued  int
	Delivered int
	Failed    int
	Pending   int
	Summary   bool
	Skipped   int
	PushErr   error
}

// RunCycle ejecuta un ciclo completo: carga, plan, encolado y drenaje.
func RunCycle(ctx context.Context, deps Deps) (Result, error) {
	if deps.Load == nil || deps.Store == nil {
		return Result{}, errors.New("watch: ciclo sin loader o store")
	}
	if len(deps.Channels) == 0 {
		return Result{}, errors.New("watch: ciclo sin canales")
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}

	bundle, err := deps.Load(ctx)
	if err != nil {
		return Result{}, err
	}
	if !bundle.Saved {
		return Result{ScanID: bundle.ScanID}, ErrSinEscaneo
	}

	states, err := deps.Store.TriageAll(ctx)
	if err != nil {
		return Result{ScanID: bundle.ScanID}, err
	}
	now := deps.Now()
	plan := BuildPlan(bundle, states)
	result := Result{
		ScanID:  bundle.ScanID,
		Alerts:  len(plan.Alerts),
		Skipped: plan.Skipped,
	}

	enqueued, err := enqueueAlerts(ctx, deps, bundle, plan, now)
	if err != nil {
		return result, err
	}
	result.Enqueued += enqueued

	summary, ok := SummaryEvent(now, deps.SummaryHour, deps.Host, plan, bundle.Sources)
	if ok {
		enqueued, err = enqueueEvent(ctx, deps, summary, store.EventResumen, now)
		if err != nil {
			return result, err
		}
		result.Enqueued += enqueued
		result.Summary = true
	}

	delivered, failed, pending, err := Drain(ctx, deps.Store, deps.Channels, deps.MaxDeliveries)
	result.Delivered = delivered
	result.Failed = failed
	result.Pending = pending
	if err != nil {
		return result, err
	}
	if deps.Push != nil {
		if err := deps.Push(ctx, bundle, states); err != nil {
			result.PushErr = err
		}
	}
	return result, nil
}

func enqueueAlerts(ctx context.Context, deps Deps, bundle *inventory.Bundle, plan Plan, now time.Time) (int, error) {
	enqueued := 0
	for _, item := range plan.Alerts {
		event := alert.NewAlert(
			fmt.Sprintf("alerta:%s:%d", item.Key, item.ScanID),
			now,
			deps.Host,
			string(item.Triage),
			findingFrom(item.Candidate),
			convertSources(bundle.Sources),
		)
		count, err := enqueueEvent(ctx, deps, event, store.EventAlerta, now)
		if err != nil {
			return enqueued, err
		}
		enqueued += count
	}
	return enqueued, nil
}

func enqueueEvent(ctx context.Context, deps Deps, event alert.Event, kind string, now time.Time) (int, error) {
	body, err := json.Marshal(event)
	if err != nil {
		return 0, fmt.Errorf("watch: serializar evento %s: %w", event.ID, err)
	}
	enqueued := 0
	for _, channel := range deps.Channels {
		if _, err := deps.Store.EnqueueEvent(ctx, store.OutboxEvent{
			Key:       event.ID,
			Kind:      kind,
			Channel:   channel.Name(),
			Payload:   body,
			CreatedAt: now,
		}); err != nil {
			return enqueued, err
		}
		enqueued++
	}
	return enqueued, nil
}

// Drain intenta entregar los pendientes en orden de inserción.
func Drain(ctx context.Context, st store.Store, channels []alert.Transport, limit int) (int, int, int, error) {
	byName := make(map[string]alert.Transport, len(channels))
	for _, channel := range channels {
		byName[channel.Name()] = channel
	}

	events, err := st.PendingEvents(ctx, limit)
	if err != nil {
		return 0, 0, 0, err
	}

	delivered, failed := 0, 0
	for _, event := range events {
		channel, ok := byName[event.Channel]
		if !ok {
			failed++
			_ = st.MarkEventFailed(ctx, event.ID, "canal no configurado", time.Now().UTC())
			continue
		}
		msg := alert.Message{Body: event.Payload, Kind: event.Kind}
		if err := channel.Send(ctx, msg); err != nil {
			failed++
			_ = st.MarkEventFailed(ctx, event.ID, err.Error(), time.Now().UTC())
			continue
		}
		if err := st.MarkEventDelivered(ctx, event.ID, time.Now().UTC()); err != nil {
			return delivered, failed, len(events) - delivered, err
		}
		delivered++
	}
	return delivered, failed, len(events) - delivered, nil
}

func findingFrom(candidate priority.Candidate) alert.Finding {
	return alert.Finding{
		Key:          candidate.Key,
		Kind:         candidate.Kind,
		Service:      candidate.Service,
		Port:         candidate.Port,
		CVEID:        candidate.CVEID,
		Severity:     candidate.Severity,
		Exposed:      candidate.Exposed,
		KEV:          candidate.KEV,
		EPSS:         candidate.EPSS,
		FixedVersion: candidate.FixedVersion,
		Evidence:     candidate.Evidence,
		Source:       candidate.Source,
	}
}
