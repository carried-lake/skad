package scanpush

import (
	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/inventory"
)

// BuildPayload arma el contrato v2 acotado desde el inventario local.
func BuildPayload(out inventory.Output) ingest.Payload {
	services := make([]ingest.Service, 0)
	if out.Inventory != nil {
		services = make([]ingest.Service, 0, len(out.Inventory.Services))
		for _, service := range out.Inventory.Services {
			item := ingest.Service{
				Name:    service.Name,
				Kind:    service.Kind,
				Version: service.Version,
				Product: service.Product,
			}
			if service.CPE != nil {
				item.CPE = &ingest.CPE{
					Vendor:  service.CPE.Vendor,
					Product: service.CPE.Product,
				}
			}
			services = append(services, item)
		}
	}

	sources := make([]ingest.Source, 0, len(out.Sources))
	for _, source := range out.Sources {
		sources = append(sources, ingest.Source{
			Name:      source.Name,
			UpdatedAt: source.UpdatedAt,
		})
	}

	return ingest.Payload{
		ContractVersion: ingest.ContractVersion,
		Host:            out.Host,
		AgentID:         out.AgentID,
		ScannedAt:       out.ScannedAt.UTC(),
		Services:        services,
		Sources:         sources,
	}
}
