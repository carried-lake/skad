package discovery

import (
	"context"
	"fmt"
	"strings"
)

// PacmanBackend implementa PackageBackend para Arch y derivadas.
type PacmanBackend struct{}

func (PacmanBackend) Family() string { return FamilyArch }

func (PacmanBackend) Name() string { return "pacman" }

func (PacmanBackend) Packages(ctx context.Context, runner Runner) ([]Package, error) {
	out, err := runner.Run(ctx, "pacman", "-Q")
	if err != nil {
		return nil, fmt.Errorf("discovery: listar paquetes: %w", err)
	}
	return parsePacmanQ(out)
}

func (PacmanBackend) Owners(ctx context.Context, runner Runner, paths []string) (map[string]string, error) {
	if len(paths) == 0 {
		return map[string]string{}, nil
	}
	args := append([]string{"-Qo"}, paths...)
	out, err := runner.Run(ctx, "pacman", args...)
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("discovery: buscar dueños de rutas: %w", err)
	}
	return parsePacmanQo(out), nil
}

// ParsePacmanPackages expone el parser de pacman -Q para otras fuentes.
func ParsePacmanPackages(data []byte) ([]Package, error) {
	return parsePacmanQ(data)
}

// parsePacmanQ lee `pacman -Q`: nombre y versión separados por el último espacio.
func parsePacmanQ(data []byte) ([]Package, error) {
	var packages []Package
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		if i <= 0 || i == len(line)-1 {
			return nil, fmt.Errorf("discovery: línea de pacman -Q inválida: %q", line)
		}
		packages = append(packages, Package{
			Name:    strings.TrimSpace(line[:i]),
			Version: strings.TrimSpace(line[i+1:]),
		})
	}
	return packages, nil
}

// parsePacmanQo lee `/ruta is owned by paquete versión`; omite rutas sin dueño.
func parsePacmanQo(data []byte) map[string]string {
	owners := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		path, rest, ok := strings.Cut(line, " is owned by ")
		if !ok || !strings.HasPrefix(path, "/") {
			continue
		}
		pkg, _, ok := strings.Cut(rest, " ")
		pkg = strings.TrimSpace(pkg)
		if !ok || pkg == "" {
			continue
		}
		owners[strings.TrimSpace(path)] = packageBase(pkg)
	}
	return owners
}
