// Package history compara escaneos para responder qué cambió desde el anterior.
package history

import (
	"sort"
	"strings"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/store"
)

// Nombres de las listas del diff.
const (
	ChangeNew      = "nuevo"
	ChangeResolved = "resuelto"
	ChangeChanged  = "cambiado"
)

// State resume los campos que participan en el diff de un hallazgo.
type State struct {
	Severity  string `json:"severity"`
	Priority  string `json:"priority,omitempty"`
	Exploited bool   `json:"exploited"`
}

// Change describe un hallazgo nuevo, resuelto o cambiado.
type Change struct {
	Key      string   `json:"key"`
	Kind     string   `json:"kind"`
	Service  string   `json:"service,omitempty"`
	State    State    `json:"state"`
	Previous *State   `json:"previous,omitempty"`
	Fields   []string `json:"fields,omitempty"`
}

// Diff es la comparación entre el escaneo actual y el anterior.
type Diff struct {
	HasPrevious       bool       `json:"has_previous"`
	PreviousScanID    int64      `json:"previous_scan_id,omitempty"`
	PreviousScannedAt *time.Time `json:"previous_scanned_at,omitempty"`
	Message           string     `json:"message,omitempty"`
	New               []Change   `json:"new"`
	Resolved          []Change   `json:"resolved"`
	Changed           []Change   `json:"changed"`
}

// Compare compara dos escaneos. Sin anterior, el diff lo informa y no marca
// hallazgos como nuevos.
func Compare(previous, current *store.Scan) *Diff {
	diff := &Diff{
		New:      []Change{},
		Resolved: []Change{},
		Changed:  []Change{},
	}
	if current == nil {
		current = &store.Scan{}
	}
	if previous == nil {
		diff.Message = "sin escaneo anterior"
		return diff
	}

	diff.HasPrevious = true
	diff.PreviousScanID = previous.ID
	if !previous.ScannedAt.IsZero() {
		scannedAt := previous.ScannedAt
		diff.PreviousScannedAt = &scannedAt
	}

	before := index(previous.Findings)
	after := index(current.Findings)

	for key, finding := range after {
		old, ok := before[key]
		if !ok {
			diff.New = append(diff.New, changeOf(finding, nil))
			continue
		}
		fields := changedFields(old, finding)
		if len(fields) == 0 {
			continue
		}
		change := changeOf(finding, &old)
		change.Fields = fields
		diff.Changed = append(diff.Changed, change)
	}
	for key, finding := range before {
		if _, ok := after[key]; !ok {
			diff.Resolved = append(diff.Resolved, changeOf(finding, nil))
		}
	}

	sortChanges(diff.New)
	sortChanges(diff.Resolved)
	sortChanges(diff.Changed)
	return diff
}

func index(findings []store.Finding) map[string]store.Finding {
	indexed := make(map[string]store.Finding, len(findings))
	for _, finding := range findings {
		if finding.Key == "" {
			continue
		}
		indexed[finding.Key] = finding
	}
	return indexed
}

func changeOf(finding store.Finding, previous *store.Finding) Change {
	change := Change{
		Key:     finding.Key,
		Kind:    finding.Kind,
		Service: finding.Service,
		State:   stateOf(finding),
	}
	if previous != nil {
		state := stateOf(*previous)
		change.Previous = &state
	}
	return change
}

func stateOf(finding store.Finding) State {
	return State{
		Severity:  finding.Severity,
		Priority:  finding.Priority,
		Exploited: finding.Exploited,
	}
}

func changedFields(before, after store.Finding) []string {
	fields := make([]string, 0, 3)
	if !sameText(before.Severity, after.Severity) {
		fields = append(fields, "severidad")
	}
	if !sameText(before.Priority, after.Priority) {
		fields = append(fields, "prioridad")
	}
	if before.Exploited != after.Exploited {
		fields = append(fields, "explotación")
	}
	return fields
}

func sameText(left, right string) bool {
	return strings.EqualFold(strings.TrimSpace(left), strings.TrimSpace(right))
}

func sortChanges(changes []Change) {
	sort.SliceStable(changes, func(i, j int) bool {
		if changes[i].Kind != changes[j].Kind {
			return changes[i].Kind < changes[j].Kind
		}
		return changes[i].Key < changes[j].Key
	})
}
