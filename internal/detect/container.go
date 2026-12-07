package detect

import (
	"context"
	"fmt"
	"strings"

	"github.com/fabian/api-noticias-y-cves/internal/discovery"
)

// Runner ejecuta comandos para inspeccionar contenedores.
type ContainerRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ContainerInspection es lo que se puede leer de un contenedor activo.
type ContainerInspection struct {
	Name      string
	Image     string
	Family    string
	Ecosystem string
	Release   string
	Packages  map[string]string
	Warnings  []string
}

// ContainerScanner lee /etc/os-release y los paquetes del mapping.
type ContainerScanner struct {
	Runner ContainerRunner
}

// Inspect inspecciona un contenedor y filtra los paquetes pedidos.
func (s ContainerScanner) Inspect(ctx context.Context, name, image string, wanted []string) ContainerInspection {
	inspection := ContainerInspection{
		Name:     name,
		Image:    image,
		Family:   discovery.FamilyUnknown,
		Packages: map[string]string{},
	}
	if s.Runner == nil {
		inspection.Warnings = append(inspection.Warnings,
			fmt.Sprintf("contenedor %s: no hay runner para inspeccionarlo", name))
		return inspection
	}

	osRelease, err := s.Runner.Run(ctx, "podman", "exec", name, "cat", "/etc/os-release")
	if err != nil {
		inspection.Warnings = append(inspection.Warnings,
			fmt.Sprintf("contenedor %s: no se pudo leer /etc/os-release: %v", name, err))
		return inspection
	}

	release := discovery.ParseRelease(osRelease)
	inspection.Family = release.Family()
	inspection.Release = release.ID
	if ecosystem, ok := release.Ecosystem(); ok {
		inspection.Ecosystem = ecosystem
	}

	switch inspection.Family {
	case discovery.FamilyDebian:
		s.readPackages(ctx, name, wanted, &inspection, "dpkg-query", "-W", "-f=${Package}\t${source:Package}\t${Version}\n")
	case discovery.FamilyArch:
		s.readPackages(ctx, name, wanted, &inspection, "pacman", "-Q")
	default:
		family := strings.TrimSpace(release.ID)
		if family == "" {
			family = "desconocida"
		}
		inspection.Warnings = append(inspection.Warnings,
			fmt.Sprintf("contenedor %s: familia %q sin fuente nativa; los conteos quedan en —", name, family))
	}
	return inspection
}

func (s ContainerScanner) readPackages(ctx context.Context, name string, wanted []string, inspection *ContainerInspection, command string, args ...string) {
	commandArgs := append([]string{"exec", name, command}, args...)
	out, err := s.Runner.Run(ctx, "podman", commandArgs...)
	if err != nil {
		inspection.Warnings = append(inspection.Warnings,
			fmt.Sprintf("contenedor %s: no se pudieron leer los paquetes: %v", name, err))
		return
	}

	var packages []discovery.Package
	if command == "dpkg-query" {
		packages, err = discovery.ParseDpkgPackages(out)
	} else {
		packages, err = discovery.ParsePacmanPackages(out)
	}
	if err != nil {
		inspection.Warnings = append(inspection.Warnings,
			fmt.Sprintf("contenedor %s: salida de %s inválida: %v", name, command, err))
		return
	}
	inspection.Packages = filterSources(packages, wanted)
}

func filterSources(packages []discovery.Package, wanted []string) map[string]string {
	allowed := make(map[string]bool, len(wanted))
	for _, source := range wanted {
		allowed[strings.ToLower(strings.TrimSpace(source))] = true
	}

	out := make(map[string]string)
	for _, pkg := range packages {
		source := pkg.SourceName()
		if source == "" {
			continue
		}
		if len(allowed) > 0 && !allowed[strings.ToLower(source)] {
			continue
		}
		if _, exists := out[source]; !exists || pkg.PackageName() == source {
			out[source] = pkg.Version
		}
	}
	return out
}
