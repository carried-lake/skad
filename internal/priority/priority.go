// Package priority clasifica hallazgos en "Actuar ahora" y "Revisar después"
// y aplica el filtro de severidad compartido por la TUI y el inventario JSON.
package priority

import (
	"fmt"
	"sort"
	"strings"

	"github.com/fabian/skad/internal/catalog"
)

// KindCVE identifica un hallazgo de catálogo; el resto son hallazgos de
// exposición (telnet, ssh-unused, all-interfaces).
const KindCVE = "cve"

// DefaultEPSSThreshold es el corte de EPSS para considerar explotación activa.
const DefaultEPSSThreshold = 0.5

// Severity ordena las severidades de menor a mayor.
type Severity int

const (
	SeverityUnknown Severity = iota
	SeverityBaja
	SeverityMedia
	SeverityAlta
	SeverityCritica
)

// Label devuelve la etiqueta corta que usa la interfaz.
func (s Severity) Label() string {
	switch s {
	case SeverityCritica:
		return "CRÍTICA"
	case SeverityAlta:
		return "ALTA"
	case SeverityMedia:
		return "MEDIA"
	case SeverityBaja:
		return "BAJA"
	default:
		return "S/D"
	}
}

// ParseSeverity normaliza los nombres que usan Debian, NVD, OSV y la TUI.
func ParseSeverity(value string) Severity {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "CRITICA", "CRÍTICA", "CRITICAL":
		return SeverityCritica
	case "ALTA", "HIGH":
		return SeverityAlta
	case "MEDIA", "MEDIUM", "MODERATE", "MODERADA":
		return SeverityMedia
	case "BAJA", "LOW":
		return SeverityBaja
	default:
		return SeverityUnknown
	}
}

// Level es el nivel mínimo visible. LevelDefault equivale a ALTA.
type Level int

const (
	LevelDefault Level = iota
	LevelCritica
	LevelAlta
	LevelMedia
	LevelBaja
	LevelTodas
)

var validLevels = "critica, alta, media, baja, todas"

// ParseLevel acepta los nombres en español e inglés del flag y la variable.
func ParseLevel(value string) (Level, error) {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "CRITICA", "CRÍTICA", "CRITICAL":
		return LevelCritica, nil
	case "ALTA", "HIGH":
		return LevelAlta, nil
	case "MEDIA", "MEDIUM", "MODERATE":
		return LevelMedia, nil
	case "BAJA", "LOW":
		return LevelBaja, nil
	case "TODAS", "TODOS", "ALL":
		return LevelTodas, nil
	default:
		return LevelDefault, fmt.Errorf("valor inválido %q (válidos: %s)", value, validLevels)
	}
}

// Normalize convierte el valor cero en el nivel por defecto (ALTA).
func (l Level) Normalize() Level {
	if l == LevelDefault {
		return LevelAlta
	}
	return l
}

// Label devuelve el nombre visible del nivel.
func (l Level) Label() string {
	switch l.Normalize() {
	case LevelCritica:
		return "CRÍTICA"
	case LevelMedia:
		return "MEDIA"
	case LevelBaja:
		return "BAJA"
	case LevelTodas:
		return "TODAS"
	default:
		return "ALTA"
	}
}

// HeaderLabel describe el filtro para la cabecera.
func (l Level) HeaderLabel() string {
	if l.Normalize() == LevelTodas {
		return "TODAS"
	}
	return "≥ " + l.Label()
}

// Allows indica si una severidad pasa el nivel mínimo.
func (l Level) Allows(severity Severity) bool {
	return severity >= l.minSeverity()
}

func (l Level) minSeverity() Severity {
	switch l.Normalize() {
	case LevelCritica:
		return SeverityCritica
	case LevelMedia:
		return SeverityMedia
	case LevelBaja:
		return SeverityBaja
	case LevelTodas:
		return SeverityUnknown
	default:
		return SeverityAlta
	}
}

// Next rota CRÍTICA → ALTA → MEDIA → BAJA → TODAS → CRÍTICA.
func (l Level) Next() Level {
	switch l.Normalize() {
	case LevelCritica:
		return LevelAlta
	case LevelAlta:
		return LevelMedia
	case LevelMedia:
		return LevelBaja
	case LevelBaja:
		return LevelTodas
	default:
		return LevelCritica
	}
}

// Action es el destino de un hallazgo en la pantalla principal.
type Action string

const (
	ActionActuar  Action = "actuar"
	ActionRevisar Action = "revisar"
)

// Candidate es un hallazgo listo para priorizar. La TUI y `inventory --json`
// comparten este tipo para que muestren lo mismo.
type Candidate struct {
	Key              string            `json:"key"`
	Kind             string            `json:"kind"`
	Service          string            `json:"service,omitempty"`
	Port             string            `json:"port,omitempty"`
	CVEID            string            `json:"cve_id,omitempty"`
	Severity         string            `json:"severity,omitempty"`
	SeverityBySource map[string]string `json:"severity_by_source,omitempty"`
	Action           Action            `json:"action"`
	Exposed          bool              `json:"exposed"`
	KEV              bool              `json:"kev,omitempty"`
	KEVDateAdded     string            `json:"kev_added,omitempty"`
	News             bool              `json:"exploitation_news,omitempty"`
	Alerted          bool              `json:"alerted,omitempty"`
	Alerts           []catalog.Alert   `json:"alerts,omitempty"`
	EPSS             *float64          `json:"epss,omitempty"`
	EPSSPercentile   *float64          `json:"epss_percentile,omitempty"`
	FixedVersion     string            `json:"fixed_version,omitempty"`
	Summary          string            `json:"summary,omitempty"`
	Evidence         string            `json:"evidence,omitempty"`
	Source           string            `json:"source,omitempty"`
	Status           string            `json:"-"`
	InstalledVersion string            `json:"-"`
	Units            []string          `json:"-"`
	ActionReason     string            `json:"-"`
}

// Decide aplica la regla D6: exposición + severidad alta o crítica +
// explotación activa; la exposición alta por configuración también actúa.
func Decide(candidate Candidate, epssThreshold float64) Action {
	if epssThreshold <= 0 {
		epssThreshold = DefaultEPSSThreshold
	}
	severity := ParseSeverity(candidate.Severity)

	if candidate.Kind != "" && candidate.Kind != KindCVE {
		if severity >= SeverityAlta {
			return ActionActuar
		}
		return ActionRevisar
	}

	if !candidate.Exposed || severity < SeverityAlta || summaryLimitedToMusl(candidate.Summary) {
		return ActionRevisar
	}
	if candidate.KEV || candidate.News || candidate.Alerted {
		return ActionActuar
	}
	if candidate.EPSS != nil && *candidate.EPSS >= epssThreshold {
		return ActionActuar
	}
	return ActionRevisar
}

func actionReason(candidate Candidate) string {
	if candidate.Kind == KindCVE && summaryLimitedToMusl(candidate.Summary) {
		return "CVE limitada a musl libc; el host usa glibc"
	}
	return ""
}

func summaryLimitedToMusl(summary string) bool {
	text := strings.ToLower(summary)
	if !strings.Contains(text, "musl") {
		return false
	}
	if strings.Contains(text, "not musl") || strings.Contains(text, "without musl") {
		return false
	}
	for _, marker := range []string{
		"when musl", "when the musl", "using musl", "with musl", "on musl",
		"musl libc is used", "musl libc only", "musl only", "only musl", "musl-based",
	} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// Hidden cuenta los hallazgos que el nivel dejó fuera de una lista.
type Hidden struct {
	Critica      int `json:"critica"`
	Alta         int `json:"alta"`
	Media        int `json:"media"`
	Baja         int `json:"baja"`
	SinSeveridad int `json:"sin_severidad"`
}

// Total suma los hallazgos ocultos.
func (h Hidden) Total() int {
	return h.Critica + h.Alta + h.Media + h.Baja + h.SinSeveridad
}

func (h *Hidden) add(severity Severity) {
	switch severity {
	case SeverityCritica:
		h.Critica++
	case SeverityAlta:
		h.Alta++
	case SeverityMedia:
		h.Media++
	case SeverityBaja:
		h.Baja++
	default:
		h.SinSeveridad++
	}
}

// Add devuelve la suma de dos conteos.
func (h Hidden) Add(other Hidden) Hidden {
	return Hidden{
		Critica:      h.Critica + other.Critica,
		Alta:         h.Alta + other.Alta,
		Media:        h.Media + other.Media,
		Baja:         h.Baja + other.Baja,
		SinSeveridad: h.SinSeveridad + other.SinSeveridad,
	}
}

// Line arma la línea de ocultos que se muestra al pie de cada lista.
func (h Hidden) Line() string {
	summary := h.Summary()
	if summary == "" {
		return ""
	}
	return summary + " (s para cambiar)"
}

// Summary es la línea de ocultos sin el atajo de la TUI.
func (h Hidden) Summary() string {
	parts := make([]string, 0, 5)
	add := func(count int, singular, plural string) {
		if count <= 0 {
			return
		}
		name := plural
		if count == 1 {
			name = singular
		}
		parts = append(parts, fmt.Sprintf("%d %s", count, name))
	}
	add(h.Critica, "crítica", "críticas")
	add(h.Alta, "alta", "altas")
	add(h.Media, "media", "medias")
	add(h.Baja, "baja", "bajas")
	add(h.SinSeveridad, "sin severidad", "sin severidad")
	if len(parts) == 0 {
		return ""
	}

	word := "ocultas"
	if h.Total() == 1 {
		word = "oculta"
	}
	return strings.Join(parts, " · ") + " " + word
}

// Report es el resultado de aplicar el nivel a todos los candidatos.
type Report struct {
	Level         Level       `json:"-"`
	LevelLabel    string      `json:"min_severity"`
	Actuar        []Candidate `json:"actuar"`
	Revisar       []Candidate `json:"revisar"`
	Hidden        Hidden      `json:"hidden"`
	HiddenActuar  Hidden      `json:"hidden_actuar"`
	HiddenRevisar Hidden      `json:"hidden_revisar"`
}

// Build clasifica y filtra los candidatos. KEV o noticia de explotación se
// muestran siempre; sin severidad solo aparece con nivel TODAS.
func Build(candidates []Candidate, level Level, epssThreshold float64) Report {
	level = level.Normalize()
	if epssThreshold <= 0 {
		epssThreshold = DefaultEPSSThreshold
	}

	report := Report{
		Level:      level,
		LevelLabel: level.Label(),
		Actuar:     []Candidate{},
		Revisar:    []Candidate{},
	}
	for _, candidate := range candidates {
		candidate.Action = Decide(candidate, epssThreshold)
		candidate.ActionReason = actionReason(candidate)
		action := candidate.Action
		exempt := candidate.KEV || candidate.News || candidate.Alerted
		visible := exempt || level.Allows(ParseSeverity(candidate.Severity))

		list := &report.Revisar
		hidden := &report.HiddenRevisar
		if action == ActionActuar {
			list = &report.Actuar
			hidden = &report.HiddenActuar
		}
		if !visible {
			hidden.add(ParseSeverity(candidate.Severity))
			continue
		}
		*list = append(*list, candidate)
	}

	sortCandidates(report.Actuar)
	sortCandidates(report.Revisar)
	report.Hidden = report.HiddenActuar.Add(report.HiddenRevisar)
	return report
}

func sortCandidates(candidates []Candidate) {
	sort.SliceStable(candidates, func(i, j int) bool {
		left := ParseSeverity(candidates[i].Severity)
		right := ParseSeverity(candidates[j].Severity)
		if left != right {
			return left > right
		}
		return candidates[i].Key < candidates[j].Key
	})
}
