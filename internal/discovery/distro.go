package discovery

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
)

// Familias de distribución y valores aceptados por --distro/DISTRO.
const (
	FamilyDebian  = "debian"
	FamilyArch    = "arch"
	FamilyWindows = "windows"
	FamilyUnknown = "unknown"

	DistroAuto    = "auto"
	DistroDebian  = "debian"
	DistroArch    = "arch"
	DistroWindows = "windows"
)

// Orígenes de la selección de familia.
const (
	SourceOSRelease = "os-release"
	SourceOverride  = "override"
	SourceGOOS      = "goos"
	SourceProbe     = "probe"
	SourceFixtures  = "fixtures"
)

const defaultOSReleasePath = "/etc/os-release"

// PackageBackend lee paquetes instalados y el dueño de una ruta.
type PackageBackend interface {
	Family() string
	Name() string
	Packages(ctx context.Context, runner Runner) ([]Package, error)
	Owners(ctx context.Context, runner Runner, paths []string) (map[string]string, error)
}

// Selection es la familia detectada y el backend que la implementa.
type Selection struct {
	Family  string
	Backend PackageBackend
	Source  string
	Release Release
}

// DetectOptions controla la detección. OSRelease permite inyectar el contenido
// para los tests; vacío lee OSReleasePath (o /etc/os-release). GOOS vacío usa
// runtime.GOOS.
type DetectOptions struct {
	Override      string
	GOOS          string
	OSReleasePath string
	OSRelease     []byte
}

// Detect aplica override, GOOS, /etc/os-release y probe, en ese orden.
func Detect(ctx context.Context, runner Runner, opts DetectOptions) (Selection, error) {
	override := strings.ToLower(strings.TrimSpace(opts.Override))
	switch override {
	case "", DistroAuto:
	case DistroDebian:
		return selection(FamilyDebian, SourceOverride), nil
	case DistroArch:
		return selection(FamilyArch, SourceOverride), nil
	case DistroWindows:
		return selection(FamilyWindows, SourceOverride), nil
	default:
		return Selection{}, fmt.Errorf(
			"discovery: --distro/DISTRO inválido: %q (valores: auto, debian, arch, windows)", opts.Override)
	}

	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	if strings.EqualFold(goos, "windows") {
		return selection(FamilyWindows, SourceGOOS), nil
	}

	data := opts.OSRelease
	if data == nil {
		data = readOSRelease(opts.OSReleasePath)
	}
	release := ParseRelease(data)
	if family := release.Family(); family != FamilyUnknown {
		selected := selection(family, SourceOSRelease)
		selected.Release = release
		return selected, nil
	}
	if family := probeFamily(ctx, runner); family != FamilyUnknown {
		return selection(family, SourceProbe), nil
	}
	return Selection{Family: FamilyUnknown, Source: SourceProbe}, nil
}

func selection(family, source string) Selection {
	return Selection{Family: family, Backend: backendFor(family), Source: source}
}

func backendFor(family string) PackageBackend {
	switch family {
	case FamilyDebian:
		return DpkgBackend{}
	case FamilyArch:
		return PacmanBackend{}
	default:
		return nil
	}
}

func readOSRelease(path string) []byte {
	if path == "" {
		path = defaultOSReleasePath
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return data
}

// parseOSRelease lee pares KEY=value y quita las comillas.
func parseOSRelease(data []byte) map[string]string {
	fields := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			continue
		}
		value = strings.TrimSpace(value)
		value = strings.Trim(value, `"'`)
		fields[strings.TrimSpace(key)] = value
	}
	return fields
}

var debianIDs = map[string]bool{
	"debian": true, "ubuntu": true, "linuxmint": true, "pop": true, "raspbian": true,
}

var archIDs = map[string]bool{
	"arch": true, "archlinux": true, "cachyos": true, "manjaro": true,
	"endeavouros": true, "artix": true,
}

func familyFromOSRelease(fields map[string]string) string {
	if family := familyForID(strings.ToLower(fields["ID"])); family != FamilyUnknown {
		return family
	}
	for _, token := range strings.Fields(strings.ToLower(fields["ID_LIKE"])) {
		if family := familyForID(token); family != FamilyUnknown {
			return family
		}
	}
	return FamilyUnknown
}

func familyForID(id string) string {
	switch {
	case debianIDs[id]:
		return FamilyDebian
	case archIDs[id]:
		return FamilyArch
	default:
		return FamilyUnknown
	}
}

// probeFamily consulta primero dpkg-query y luego pacman, como el diseño.
func probeFamily(ctx context.Context, runner Runner) string {
	if runner == nil {
		return FamilyUnknown
	}
	if _, err := runner.Run(ctx, "dpkg-query", "--version"); err == nil {
		return FamilyDebian
	}
	if _, err := runner.Run(ctx, "pacman", "--version"); err == nil {
		return FamilyArch
	}
	return FamilyUnknown
}
