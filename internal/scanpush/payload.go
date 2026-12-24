package scanpush

import (
	"sort"
	"strings"

	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/triage"
)

// BuildPayload arma el contrato v3 con hallazgos y triage desde el inventario local.
func BuildPayload(out inventory.Output, states map[string]store.TriageEntry) ingest.Payload {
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
		Triage:          buildTriage(states),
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
			action := c.Action
			if action == "" {
				action = priority.Decide(c, priority.DefaultEPSSThreshold)
			}
			findings = append(findings, ingest.Finding{
				Key:            c.Key,
				Kind:           priority.KindCVE,
				CVEID:          c.CVEID,
				Service:        c.Service,
				Version:        c.InstalledVersion,
				FixedVersion:   c.FixedVersion,
				Severity:       c.Severity,
				Evidence:       c.Evidence,
				Source:         c.Source,
				Priority:       string(action),
				Exposed:        c.Exposed,
				KEV:            c.KEV,
				KEVDateAdded:   c.KEVDateAdded,
				EPSS:           c.EPSS,
				EPSSPercentile: c.EPSSPercentile,
			})
		}
	}
	for _, f := range out.Findings {
		if f.ID == "" || vistos[f.ID] {
			continue
		}
		vistos[f.ID] = true
		action := f.Priority
		if action == "" {
			action = string(priority.Decide(priority.Candidate{
				Key: f.ID, Kind: f.Kind, Service: f.Service,
				Severity: f.Severity, Evidence: f.Evidence, Source: f.Source,
			}, priority.DefaultEPSSThreshold))
		}
		findings = append(findings, ingest.Finding{
			Key:      f.ID,
			Kind:     f.Kind,
			Service:  f.Service,
			Severity: f.Severity,
			Evidence: f.Evidence,
			Source:   f.Source,
			Priority: action,
		})
	}
	return findings
}

func buildTriage(states map[string]store.TriageEntry) *[]triage.Entry {
	entries := make([]triage.Entry, 0, len(states))
	for _, entry := range states {
		entries = append(entries, triage.Entry{
			Key:       entry.Key,
			State:     entry.State,
			Note:      entry.Note,
			UpdatedAt: entry.UpdatedAt.UTC(),
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Key < entries[j].Key })
	return &entries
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
