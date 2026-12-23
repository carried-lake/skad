// Package progress propaga eventos de avance del escaneo sin acoplar la UI.
package progress

import (
	"context"
	"time"
)

const (
	PhaseDiscovery  = "descubrimiento"
	PhaseDetection  = "deteccion"
	PhaseEnrichment = "enriquecimiento"
	PhaseNews       = "noticias"
	PhaseMetadata   = "metadatos"
	PhaseExposure   = "exposicion"
	PhasePriority   = "prioridad"

	SourceOSV   = "osv"
	SourceArch  = "arch-asa"
	SourceMSRC  = "msrc"
	SourceKEV   = "kev"
	SourceEPSS  = "epss"
	SourceCSIRT = "csirt"
	SourceCIRCL = "circl"
	SourceNVD   = "nvd"
	SourceEUVD  = "euvd"

	StateConsulting = "consultando"
	StateOK         = "ok"
	StateCache      = "cache"
	StateError      = "error"
	StateSkipped    = "omitida"
)

// Event describe un hito o estado de una fuente durante la carga.
type Event struct {
	Phase   string
	Source  string
	State   string
	Current int
	Total   int
	Detail  string
	At      time.Time
}

// Observer recibe los eventos de progreso.
type Observer func(Event)

type observerKey struct{}

// WithObserver asocia un observador al contexto; nil deja el contexto igual.
func WithObserver(ctx context.Context, observer Observer) context.Context {
	if observer == nil {
		return ctx
	}
	return context.WithValue(ctx, observerKey{}, observer)
}

// ObserverFrom devuelve el observador asociado al contexto, si existe.
func ObserverFrom(ctx context.Context) Observer {
	if ctx == nil {
		return nil
	}
	observer, _ := ctx.Value(observerKey{}).(Observer)
	return observer
}

// Emit notifica un evento al observador del contexto.
func Emit(ctx context.Context, event Event) {
	observer := ObserverFrom(ctx)
	if observer == nil {
		return
	}
	if event.At.IsZero() {
		event.At = time.Now().UTC()
	}
	observer(event)
}
