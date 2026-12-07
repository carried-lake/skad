package discovery

import (
	"context"
	"fmt"
	"strings"
)

// Package es una fila de dpkg-query -W.
type Package struct {
	Name    string
	Source  string
	Version string
}

// SourceName devuelve el paquete fuente limpio, sin la anotación de binNMU
// ("samba (4.22.11+dfsg-1)") ni la arquitectura, y cae al nombre del binario
// cuando el paquete no declara Source.
func (p Package) SourceName() string {
	source := p.Source
	if i := strings.IndexByte(source, ' '); i >= 0 {
		source = source[:i]
	}
	source = packageBase(source)
	if source == "" {
		source = packageBase(p.Name)
	}
	return source
}

// PackageName devuelve el nombre del binario sin arquitectura.
func (p Package) PackageName() string {
	return packageBase(p.Name)
}

func packageBase(name string) string {
	name = strings.TrimSpace(name)
	if i := strings.IndexByte(name, ':'); i >= 0 {
		name = name[:i]
	}
	return name
}

// parsePackageList lee la salida de
// dpkg-query -W -f='${Package}\t${source:Package}\t${Version}\n'.
func parsePackageList(data []byte) ([]Package, error) {
	var packages []Package
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 3 {
			return nil, fmt.Errorf("discovery: línea de dpkg-query -W inválida: %q", line)
		}
		packages = append(packages, Package{
			Name:    strings.TrimSpace(fields[0]),
			Source:  strings.TrimSpace(fields[1]),
			Version: strings.TrimSpace(fields[2]),
		})
	}
	return packages, nil
}

// parseSearchOwners lee la salida de dpkg-query -S y devuelve ruta → paquete.
// Si una ruta pertenece a varios paquetes, se queda con el primero.
func parseSearchOwners(data []byte) map[string]string {
	owners := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		pkgList, path, ok := strings.Cut(line, ": ")
		if !ok || !strings.HasPrefix(path, "/") {
			continue
		}
		pkg := strings.TrimSpace(strings.Split(pkgList, ",")[0])
		if pkg == "" {
			continue
		}
		path = strings.TrimSpace(path)
		if _, exists := owners[path]; !exists {
			owners[path] = packageBase(pkg)
		}
	}
	return owners
}

// sourceVersions agrupa la versión instalada por paquete fuente. Prefiere el
// binario que se llama igual que la fuente, como hace gen-demo-catalog.sh.
func sourceVersions(packages []Package) map[string]string {
	versions := make(map[string]string)
	exact := make(map[string]bool)

	for _, pkg := range packages {
		source := pkg.SourceName()
		if source == "" || pkg.Version == "" {
			continue
		}
		isExact := pkg.PackageName() == source
		if _, ok := versions[source]; !ok || (isExact && !exact[source]) {
			versions[source] = pkg.Version
			exact[source] = isExact
		}
	}
	return versions
}

// ParseDpkgPackages expone el parser de dpkg-query para otras fuentes.
func ParseDpkgPackages(data []byte) ([]Package, error) {
	return parsePackageList(data)
}

// readPackages lee la lista instalada con dpkg-query.
func readPackages(ctx context.Context, runner Runner) ([]Package, error) {
	out, err := runner.Run(ctx, "dpkg-query", "-W", "-f=${Package}\t${source:Package}\t${Version}\n")
	if err != nil {
		return nil, fmt.Errorf("discovery: listar paquetes: %w", err)
	}
	return parsePackageList(out)
}

// DpkgBackend implementa PackageBackend para Debian.
type DpkgBackend struct{}

func (DpkgBackend) Family() string { return FamilyDebian }

func (DpkgBackend) Name() string { return "dpkg" }

func (DpkgBackend) Packages(ctx context.Context, runner Runner) ([]Package, error) {
	return readPackages(ctx, runner)
}

func (DpkgBackend) Owners(ctx context.Context, runner Runner, paths []string) (map[string]string, error) {
	return readOwners(ctx, runner, paths)
}

// readOwners pregunta por todas las rutas en una sola llamada. Si dpkg-query
// devuelve error pero alcanzó a escribir dueños, se usan igualmente.
func readOwners(ctx context.Context, runner Runner, paths []string) (map[string]string, error) {
	if len(paths) == 0 {
		return map[string]string{}, nil
	}
	args := append([]string{"-S"}, paths...)
	out, err := runner.Run(ctx, "dpkg-query", args...)
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("discovery: buscar dueños de rutas: %w", err)
	}
	return parseSearchOwners(out), nil
}
