// Package watch ejecuta un ciclo de vigilancia: escanea, compara con el
// escaneo anterior, decide qué alertar y entrega la outbox al SIEM.
package watch

import (
	"sort"

	"github.com/fabian/api-noticias-y-cves/internal/inventory"
	"github.com/fabian/api-noticias-y-cves/internal/priority"
	"github.com/fabian/api-noticias-y-cves/internal/store"
	"github.com/fabian/api-noticias-y-cves/internal/triage"
)

// Alert es un hallazgo que merece un aviso inmediato.
type Alert struct {
	Key       string
	Reason    string
	Candidate priority.Candidate
	ScanID    int64
	Triage    triage.State
}

// Plan es el resultado de comparar el escaneo y aplicar el triage.
type Plan struct {
	Alerts      []Alert
	Actuar      int
	Revisar     int
	Silenciados int
	Skipped     int
}

// BuildPlan decide alertas y conteos del resumen. Sin escaneo guardado no hay
// plan: el ciclo no debe avisar sobre un estado no persistido.
func BuildPlan(bundle *inventory.Bundle, states map[string]store.TriageEntry) Plan {
	plan := Plan{Alerts: []Alert{}}
	if bundle == nil || !bundle.Saved {
		return plan
	}

	plan.Actuar, plan.Revisar, plan.Silenciados = countSummary(bundle.Priority, states)
	if bundle.Diff == nil || !bundle.Diff.HasPrevious {
		return plan
	}

	actuar := indexCandidates(bundle.Priority.Actuar)
	for _, key := range changedKeys(bundle) {
		candidate, ok := actuar[key]
		if !ok {
			continue
		}
		state := stateFor(states, key)
		if !state.Alertar() {
			plan.Skipped++
			continue
		}
		plan.Alerts = append(plan.Alerts, Alert{
			Key:       key,
			Reason:    reasonFor(bundle, key),
			Candidate: candidate,
			ScanID:    bundle.ScanID,
			Triage:    state,
		})
	}
	return plan
}

// stateFor devuelve el estado efectivo de una clave.
func stateFor(states map[string]store.TriageEntry, key string) triage.State {
	if entry, ok := states[key]; ok {
		return entry.State.OrNew()
	}
	return triage.Nuevo
}

func indexCandidates(candidates []priority.Candidate) map[string]priority.Candidate {
	indexed := make(map[string]priority.Candidate, len(candidates))
	for _, candidate := range candidates {
		indexed[candidate.Key] = candidate
	}
	return indexed
}

func changedKeys(bundle *inventory.Bundle) []string {
	seen := make(map[string]bool)
	keys := make([]string, 0, len(bundle.Diff.New)+len(bundle.Diff.Changed))
	for _, change := range bundle.Diff.New {
		if !seen[change.Key] {
			seen[change.Key] = true
			keys = append(keys, change.Key)
		}
	}
	for _, change := range bundle.Diff.Changed {
		if !seen[change.Key] {
			seen[change.Key] = true
			keys = append(keys, change.Key)
		}
	}
	sort.Strings(keys)
	return keys
}

func reasonFor(bundle *inventory.Bundle, key string) string {
	for _, change := range bundle.Diff.Changed {
		if change.Key == key {
			return "cambiado"
		}
	}
	return "nuevo"
}

func countSummary(report priority.Report, states map[string]store.TriageEntry) (int, int, int) {
	var actuar, revisar, silenciados int
	for _, candidate := range report.Actuar {
		if stateFor(states, candidate.Key).Silenciado() {
			silenciados++
			continue
		}
		actuar++
	}
	for _, candidate := range report.Revisar {
		if stateFor(states, candidate.Key).Silenciado() {
			silenciados++
			continue
		}
		revisar++
	}
	return actuar, revisar, silenciados
}
