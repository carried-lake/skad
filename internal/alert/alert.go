// Package alert define el contrato de eventos del escáner y sus canales de
// entrega al SIEM (webhook HTTP y syslog RFC 5424).
package alert

import (
	"context"
	"time"
)

// Schema identifica la versión del contrato JSON.
const Schema = "scanner.event/v1"

// Tipos de evento.
const (
	TipoAlerta  = "alerta"
	TipoResumen = "resumen"
)

// Source registra la fecha de una fuente que alimentó el escaneo.
type Source struct {
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Finding es el hallazgo que viaja en una alerta.
type Finding struct {
	Key          string   `json:"key"`
	Kind         string   `json:"kind"`
	Service      string   `json:"service,omitempty"`
	Port         string   `json:"port,omitempty"`
	CVEID        string   `json:"cve_id,omitempty"`
	Severity     string   `json:"severity,omitempty"`
	Exposed      bool     `json:"exposed"`
	KEV          bool     `json:"kev"`
	EPSS         *float64 `json:"epss,omitempty"`
	FixedVersion string   `json:"fixed_version,omitempty"`
	Evidence     string   `json:"evidence,omitempty"`
	Source       string   `json:"source,omitempty"`
}

// Summary es el conteo diario que viaja en un resumen.
type Summary struct {
	Actuar      int `json:"actuar"`
	Revisar     int `json:"revisar"`
	Silenciados int `json:"silenciados"`
	Total       int `json:"total"`
}

// Event es el cuerpo JSON que comparten webhook y syslog.
type Event struct {
	Schema     string    `json:"schema"`
	ID         string    `json:"id"`
	Type       string    `json:"tipo"`
	OccurredAt time.Time `json:"ocurrido_en"`
	Host       string    `json:"host"`
	Triage     string    `json:"triage"`
	Sources    []Source  `json:"sources"`
	Finding    *Finding  `json:"hallazgo,omitempty"`
	Summary    *Summary  `json:"resumen,omitempty"`
}

// NewAlert arma un evento de alerta normalizado a UTC.
func NewAlert(id string, at time.Time, host, triageState string, finding Finding, sources []Source) Event {
	return Event{
		Schema:     Schema,
		ID:         id,
		Type:       TipoAlerta,
		OccurredAt: at.UTC(),
		Host:       host,
		Triage:     triageState,
		Sources:    append([]Source{}, sources...),
		Finding:    &finding,
	}
}

// NewSummary arma un evento de resumen normalizado a UTC.
func NewSummary(id string, at time.Time, host string, summary Summary, sources []Source) Event {
	return Event{
		Schema:     Schema,
		ID:         id,
		Type:       TipoResumen,
		OccurredAt: at.UTC(),
		Host:       host,
		Sources:    append([]Source{}, sources...),
		Summary:    &summary,
	}
}

// Message es lo que recibe un transporte: el JSON ya serializado y el tipo.
type Message struct {
	Body []byte
	Kind string
}

// Transport entrega un mensaje a un canal del SIEM.
type Transport interface {
	Name() string
	Send(ctx context.Context, msg Message) error
}
