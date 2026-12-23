package progress

import (
	"context"
	"testing"
	"time"
)

func TestEmitNotificaEvento(t *testing.T) {
	var recibidos []Event
	ctx := WithObserver(context.Background(), func(event Event) {
		recibidos = append(recibidos, event)
	})
	Emit(ctx, Event{Phase: PhaseDetection, Source: SourceOSV, State: StateConsulting, Current: 1, Total: 3})
	if len(recibidos) != 1 {
		t.Fatalf("eventos = %d, quiero 1", len(recibidos))
	}
	got := recibidos[0]
	if got.Phase != PhaseDetection || got.Source != SourceOSV ||
		got.State != StateConsulting || got.Current != 1 || got.Total != 3 {
		t.Fatalf("evento = %+v", got)
	}
	if got.At.IsZero() || time.Since(got.At) > time.Minute {
		t.Fatalf("At = %v", got.At)
	}
}

func TestEmitSinObservadorEsNoop(t *testing.T) {
	Emit(context.Background(), Event{Phase: PhaseDiscovery})
	if ObserverFrom(context.Background()) != nil {
		t.Fatal("contexto sin observador devolvió uno")
	}
}

func TestWithObserverConservaValorPrevio(t *testing.T) {
	ctx := WithObserver(context.Background(), func(Event) {})
	if ObserverFrom(ctx) == nil {
		t.Fatal("falta observador")
	}
	if WithObserver(ctx, nil) != ctx {
		t.Fatal("WithObserver nil debe devolver el mismo contexto")
	}
}
