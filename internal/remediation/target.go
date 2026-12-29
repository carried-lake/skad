package remediation

import (
	"strings"

	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/priority"
)

// TargetFor resuelve si un hallazgo pertenece a un contenedor único o al host.
func TargetFor(candidate priority.Candidate, services []discovery.Service) Target {
	product := strings.TrimSpace(candidate.Service)
	if product == "" {
		return Target{}
	}
	matchName := candidate.Kind != priority.KindCVE
	var match discovery.Service
	count := 0
	for _, service := range services {
		if !serviceMatchesKey(service, product, matchName) {
			continue
		}
		if service.Kind != discovery.KindContainer {
			return Target{}
		}
		match = service
		count++
	}
	if count == 0 {
		return Target{}
	}
	target := Target{Container: true}
	if count == 1 {
		target.Name = match.Name
		target.Image = match.Image
	}
	return target
}

func serviceMatchesKey(service discovery.Service, key string, matchName bool) bool {
	if strings.EqualFold(strings.TrimSpace(service.Product), key) {
		return true
	}
	return matchName && strings.EqualFold(strings.TrimSpace(service.Name), key)
}
