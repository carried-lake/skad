package news

import (
	"context"
	"sort"
	"strings"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
)

type alertStore struct {
	catalog.Store
	alerts map[string][]catalog.Alert
}

// Wrap agrega las alertas a las CVEs que devuelve el catálogo.
func Wrap(store catalog.Store, alerts map[string][]catalog.Alert) catalog.Store {
	return &alertStore{Store: store, alerts: alerts}
}

func (s *alertStore) ByProducts(ctx context.Context, products []string) ([]catalog.CVE, error) {
	cves, err := s.Store.ByProducts(ctx, products)
	if err != nil {
		return nil, err
	}
	for i := range cves {
		id := strings.ToUpper(strings.TrimSpace(cves[i].CVEID))
		if alerts, ok := s.alerts[id]; ok {
			cves[i].Alerts = sortAlerts(alerts)
		}
	}
	return cves, nil
}

func sortAlerts(alerts []catalog.Alert) []catalog.Alert {
	out := make([]catalog.Alert, len(alerts))
	copy(out, alerts)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date > out[j].Date
		}
		return out[i].Code > out[j].Code
	})
	return out
}
