package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/fabian/skad/internal/progress"
)

type progressMsg struct {
	event progress.Event
}

type sourceProgress struct {
	Source  string
	State   string
	Current int
	Total   int
	Detail  string
}

type loadProgress struct {
	Fase    string
	Fuente  string
	Estado  string
	Actual  int
	Total   int
	Detalle string
	At      time.Time
	Sources []sourceProgress
}

var sourceOrder = []string{
	progress.SourceOSV, progress.SourceArch, progress.SourceMSRC,
	progress.SourceKEV, progress.SourceEPSS, progress.SourceCSIRT,
	progress.SourceCIRCL, progress.SourceNVD, progress.SourceEUVD,
}

func (r *resources) setProgram(program *tea.Program) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.program = program
	r.mu.Unlock()
}

func (r *resources) sendProgress(event progress.Event) {
	if r == nil {
		return
	}
	r.mu.Lock()
	program := r.program
	r.mu.Unlock()
	if program != nil {
		program.Send(progressMsg{event: event})
	}
}

func (p loadProgress) active() bool {
	return p.Fase != "" || p.Fuente != "" || len(p.Sources) > 0
}

func (p loadProgress) apply(event progress.Event) loadProgress {
	p.Fase = event.Phase
	p.Fuente = event.Source
	p.Estado = event.State
	p.Actual = event.Current
	p.Total = event.Total
	p.Detalle = event.Detail
	if !event.At.IsZero() {
		p.At = event.At
	}
	if event.Source != "" {
		p.Sources = upsertSource(p.Sources, sourceProgress{
			Source: event.Source, State: event.State,
			Current: event.Current, Total: event.Total, Detail: event.Detail,
		})
	}
	return p
}

func upsertSource(sources []sourceProgress, next sourceProgress) []sourceProgress {
	out := append([]sourceProgress(nil), sources...)
	for i := range out {
		if out[i].Source == next.Source {
			out[i] = next
			return out
		}
	}
	out = append(out, next)
	sort.SliceStable(out, func(i, j int) bool {
		return sourceRank(out[i].Source) < sourceRank(out[j].Source)
	})
	return out
}

func sourceRank(name string) int {
	for i, source := range sourceOrder {
		if source == name {
			return i
		}
	}
	return len(sourceOrder)
}

func sourceLabel(source string) string {
	switch source {
	case progress.SourceOSV:
		return "OSV"
	case progress.SourceArch:
		return "Arch"
	case progress.SourceMSRC:
		return "MSRC"
	case progress.SourceKEV:
		return "KEV"
	case progress.SourceEPSS:
		return "EPSS"
	case progress.SourceCSIRT:
		return "CSIRT"
	case progress.SourceCIRCL:
		return "CIRCL"
	case progress.SourceNVD:
		return "NVD"
	case progress.SourceEUVD:
		return "EUVD"
	default:
		return strings.ToUpper(source)
	}
}

func phaseLabel(phase string) string {
	switch phase {
	case progress.PhaseDiscovery:
		return "Buscando en la máquina"
	case progress.PhaseDetection:
		return "Detección"
	case progress.PhaseEnrichment:
		return "Enriquecimiento"
	case progress.PhaseNews:
		return "Alertas CSIRT"
	case progress.PhaseMetadata:
		return "Metadatos CVE"
	case progress.PhaseExposure:
		return "Exposición local"
	case progress.PhasePriority:
		return "Prioridad"
	default:
		return "Cargando"
	}
}

func sourceStateText(state string) string {
	switch state {
	case progress.StateConsulting:
		return "consultando…"
	case progress.StateOK:
		return "listo"
	case progress.StateCache:
		return "caché"
	case progress.StateError:
		return "sin respuesta"
	case progress.StateSkipped:
		return "omitida"
	default:
		return state
	}
}

func (p loadProgress) caption() string {
	switch p.Fase {
	case progress.PhaseDiscovery:
		return "Ping está buscando en la máquina…"
	case progress.PhaseExposure:
		return "Ping está revisando puertas y ventanas…"
	case progress.PhasePriority:
		return "Ping está armando la lista de prioridades…"
	}
	if p.Fuente != "" {
		name := sourceLabel(p.Fuente)
		switch p.Estado {
		case progress.StateOK:
			return fmt.Sprintf("Ping encontró la respuesta de %s, va por el siguiente…", name)
		case progress.StateCache:
			return fmt.Sprintf("Ping tenía guardada la respuesta de %s, va por el siguiente…", name)
		case progress.StateError:
			return fmt.Sprintf("Ping no obtuvo respuesta de %s, pero sigue con el siguiente…", name)
		case progress.StateSkipped:
			return fmt.Sprintf("Ping omitió a %s y sigue con el siguiente…", name)
		default:
			return fmt.Sprintf("Ping está consultando con los profesionales (%s)…", name)
		}
	}
	if p.Fase == progress.PhaseMetadata {
		return "Ping está ordenando las respuestas de los profesionales…"
	}
	return pingCaption(pingScanning)
}

func (p loadProgress) summaryLine(now time.Time) string {
	if !p.active() {
		return ""
	}
	partes := []string{phaseLabel(p.Fase)}
	if p.Fuente != "" {
		fuente := sourceLabel(p.Fuente) + " " + sourceStateText(p.Estado)
		if p.Total > 0 {
			fuente += fmt.Sprintf(" %d/%d", p.Actual, p.Total)
		}
		if p.Estado == progress.StateConsulting && !p.At.IsZero() {
			if espera := now.Sub(p.At); espera >= time.Second {
				fuente += fmt.Sprintf(" · esperando %s", espera.Truncate(time.Second))
			}
		}
		partes = append(partes, fuente)
	} else if p.Total > 0 {
		partes = append(partes, fmt.Sprintf("%d/%d", p.Actual, p.Total))
	}
	if p.Detalle != "" {
		partes = append(partes, p.Detalle)
	}
	return strings.Join(partes, " · ")
}

func (p loadProgress) sourceLines() []string {
	lineas := make([]string, 0, len(p.Sources))
	for _, source := range p.Sources {
		linea := fmt.Sprintf("%-6s %s", sourceLabel(source.Source), sourceStateText(source.State))
		if source.Total > 0 {
			linea += fmt.Sprintf(" · %d/%d", source.Current, source.Total)
		}
		lineas = append(lineas, linea)
	}
	return lineas
}
