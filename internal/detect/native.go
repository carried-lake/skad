package detect

import (
	"context"
	"fmt"
	"time"

	"github.com/fabian/skad/internal/progress"
)

// Query describe un paquete que debe consultarse en la fuente de su familia.
type Query struct {
	Family        string
	Ecosystem     string
	SourcePackage string
	Version       string
	Product       string
	Target        string
	Kind          string
}

// SourceDate registra la fecha de una fuente usada.
type SourceDate struct {
	Name      string
	UpdatedAt time.Time
}

// NativeResult reúne los hallazgos, fuentes, cobertura y avisos de las fuentes.
type NativeResult struct {
	Findings []SourceFindings
	Sources  []SourceDate
	Covered  []string
	Warnings []string
}

// Native orquesta las fuentes nativas OSV y Arch.
type Native struct {
	OSV  *OSVSource
	Arch *ArchSource
}

// NewNative crea el orquestador con las fuentes disponibles.
func NewNative(osv *OSVSource, arch *ArchSource) *Native {
	return &Native{OSV: osv, Arch: arch}
}

// Load consulta cada paquete en la fuente de su familia.
func (n *Native) Load(ctx context.Context, queries []Query) (NativeResult, error) {
	var result NativeResult
	if len(queries) == 0 {
		return result, nil
	}
	if n == nil {
		return result, fmt.Errorf("detect: fuentes nativas no configuradas")
	}

	attempted, succeeded := 0, 0
	var firstErr error
	covered := make(map[string]bool)
	archQueries := make([]Query, 0)
	osvTotal, osvSucceeded := 0, 0
	for _, query := range queries {
		if isOSVFamily(query.Family) {
			osvTotal++
		}
	}

	osvActual := 0
	for _, query := range queries {
		if !isOSVFamily(query.Family) {
			if isArchFamily(query.Family) {
				archQueries = append(archQueries, query)
			}
			continue
		}
		attempted++
		osvActual++
		progress.Emit(ctx, progress.Event{
			Phase: progress.PhaseDetection, Source: progress.SourceOSV,
			State: progress.StateConsulting, Current: osvActual, Total: osvTotal,
			Detail: query.SourcePackage,
		})
		if n.OSV == nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("detect: fuente OSV no configurada")
			}
			continue
		}
		response, err := n.OSV.Fetch(ctx, query.Ecosystem, query.SourcePackage, query.Version)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			result.Warnings = append(result.Warnings,
				fmt.Sprintf("OSV no disponible para %s (%s): %v", query.Product, query.SourcePackage, err))
			continue
		}
		succeeded++
		osvSucceeded++
		if response.Warning != "" {
			result.Warnings = append(result.Warnings, response.Warning)
		}
		result.Findings = append(result.Findings, SourceFindings{
			Product:         query.Product,
			Target:          query.Target,
			Kind:            query.Kind,
			UpdatedAt:       response.UpdatedAt,
			Vulnerabilities: response.Vulnerabilities,
		})
		covered[query.Product] = true
		result.addSource(SourceOSV, response.UpdatedAt)
	}
	if osvTotal > 0 {
		estado := progress.StateOK
		if osvSucceeded == 0 {
			estado = progress.StateError
		}
		progress.Emit(ctx, progress.Event{
			Phase: progress.PhaseDetection, Source: progress.SourceOSV,
			State: estado, Current: osvTotal, Total: osvTotal,
			Detail: fmt.Sprintf("%d paquetes", osvTotal),
		})
	}

	if len(archQueries) > 0 {
		attempted++
		progress.Emit(ctx, progress.Event{
			Phase: progress.PhaseDetection, Source: progress.SourceArch,
			State: progress.StateConsulting,
		})
		if n.Arch == nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("detect: tracker de Arch no configurado")
			}
			progress.Emit(ctx, progress.Event{
				Phase: progress.PhaseDetection, Source: progress.SourceArch,
				State: progress.StateError, Detail: "tracker no configurado",
			})
		} else {
			response, err := n.Arch.Groups(ctx)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				result.Warnings = append(result.Warnings, "tracker de Arch no disponible: "+err.Error())
				progress.Emit(ctx, progress.Event{
					Phase: progress.PhaseDetection, Source: progress.SourceArch,
					State: progress.StateError,
				})
			} else {
				succeeded++
				if response.Warning != "" {
					result.Warnings = append(result.Warnings, response.Warning)
				}
				estado := progress.StateOK
				if response.Cached {
					estado = progress.StateCache
				}
				progress.Emit(ctx, progress.Event{
					Phase: progress.PhaseDetection, Source: progress.SourceArch,
					State: estado,
				})
				result.addArchFindings(archQueries, response, covered)
			}
		}
	}

	if attempted > 0 && succeeded == 0 && firstErr != nil {
		return result, firstErr
	}
	for product := range covered {
		result.Covered = append(result.Covered, product)
	}
	return result, nil
}

func (r *NativeResult) addArchFindings(queries []Query, response ArchResult, covered map[string]bool) {
	packages := make(map[string]string, len(queries))
	for _, query := range queries {
		packages[query.SourcePackage] = query.Version
	}
	vulns := ArchVulnerabilities(response.Groups, packages)

	byPackage := make(map[string][]Vulnerability)
	for _, vuln := range vulns {
		byPackage[vuln.SourcePackage] = append(byPackage[vuln.SourcePackage], vuln)
	}
	for _, query := range queries {
		r.Findings = append(r.Findings, SourceFindings{
			Product:         query.Product,
			Target:          query.Target,
			Kind:            query.Kind,
			UpdatedAt:       response.UpdatedAt,
			Vulnerabilities: byPackage[query.SourcePackage],
		})
		covered[query.Product] = true
	}
	r.addSource(SourceArch, response.UpdatedAt)
}

func (r *NativeResult) addSource(name string, at time.Time) {
	for i := range r.Sources {
		if r.Sources[i].Name == name {
			if at.After(r.Sources[i].UpdatedAt) {
				r.Sources[i].UpdatedAt = at
			}
			return
		}
	}
	r.Sources = append(r.Sources, SourceDate{Name: name, UpdatedAt: at})
}

func isOSVFamily(family string) bool {
	return family == "debian"
}

func isArchFamily(family string) bool {
	return family == "arch"
}
