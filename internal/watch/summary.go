package watch

import (
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/alert"
	"github.com/fabian/api-noticias-y-cves/internal/store"
)

const summaryDateLayout = "2006-01-02"

// SummaryKey identifica el resumen de una fecha local.
func SummaryKey(at time.Time) string {
	return "resumen:" + at.Format(summaryDateLayout)
}

// SummaryDue indica si ya es la hora configurada del resumen.
func SummaryDue(at time.Time, hour int) bool {
	return hour >= 0 && hour <= 23 && at.Hour() >= hour
}

// SummaryEvent arma el evento del día; ok es falso antes de la hora.
func SummaryEvent(at time.Time, hour int, host string, plan Plan, sources []store.Source) (alert.Event, bool) {
	if !SummaryDue(at, hour) {
		return alert.Event{}, false
	}
	summary := alert.Summary{
		Actuar:      plan.Actuar,
		Revisar:     plan.Revisar,
		Silenciados: plan.Silenciados,
		Total:       plan.Actuar + plan.Revisar + plan.Silenciados,
	}
	return alert.NewSummary(SummaryKey(at), at, host, summary, convertSources(sources)), true
}

func convertSources(sources []store.Source) []alert.Source {
	converted := make([]alert.Source, 0, len(sources))
	for _, source := range sources {
		converted = append(converted, alert.Source{Name: source.Name, UpdatedAt: source.UpdatedAt})
	}
	return converted
}
