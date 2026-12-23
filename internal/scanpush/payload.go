package scanpush

import (
	"strings"

	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/priority"
)

// BuildPayload arma el contrato v3 con hallazgos desde el inventario local.
func BuildPayload(out inventory.Output) ingest.Payload {
	services := make([]ingest.Service, 0)
	var distro, osName, osVersion, osBuild, osArchitecture, packageBackend, packageSource string
	if out.Inventory != nil {
		lista := out.Inventory.All
		if len(lista) == 0 {
			lista = out.Inventory.Services
		}
		services = make([]ingest.Service, 0, len(lista))
		for _, service := range lista {
			if servicioInterno(service) {
				continue
			}
			services = append(services, servicioIngest(service))
		}
		distro = out.Inventory.Distro
		osName = out.Inventory.OSName
		osVersion = out.Inventory.OSVersion
		osBuild = out.Inventory.OSBuild
		osArchitecture = out.Inventory.OSArchitecture
		packageBackend = out.Inventory.PackageBackend
		packageSource = out.Inventory.PackageSource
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
		Findings:        buildFindings(out),
		Distro:          distro,
		OSName:          osName,
		OSVersion:       osVersion,
		OSBuild:         osBuild,
		OSArchitecture:  osArchitecture,
		PackageBackend:  packageBackend,
		PackageSource:   packageSource,
	}
}

func buildFindings(out inventory.Output) []ingest.Finding {
	findings := make([]ingest.Finding, 0)
	vistos := make(map[string]bool)
	for _, lista := range [][]priority.Candidate{out.Priority.Actuar, out.Priority.Revisar} {
		for _, c := range lista {
			if c.Kind != priority.KindCVE || vistos[c.Key] {
				continue
			}
			vistos[c.Key] = true
			findings = append(findings, ingest.Finding{
				Key:          c.Key,
				CVEID:        c.CVEID,
				Service:      c.Service,
				Version:      c.InstalledVersion,
				FixedVersion: c.FixedVersion,
				Severity:     c.Severity,
				Evidence:     c.Evidence,
				Source:       c.Source,
			})
		}
	}
	return findings
}

func servicioIngest(service discovery.Service) ingest.Service {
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
	return item
}

func servicioInterno(service discovery.Service) bool {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(service.Name)), ".service")
	if strings.HasPrefix(name, "systemd-") || strings.HasPrefix(name, "user@") {
		return true
	}
	switch name {
	case "dbus", "dbus-broker", "polkit":
		return true
	default:
		return false
	}
}
