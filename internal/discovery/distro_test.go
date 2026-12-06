package discovery

import (
	"context"
	"errors"
	"testing"
)

func TestParseOSRelease(t *testing.T) {
	fields := parseOSRelease([]byte(`NAME="CachyOS Linux"
ID=cachyos
ID_LIKE="arch linux"
# comentario
VERSION_ID=20261206
`))
	if got := fields["ID"]; got != "cachyos" {
		t.Errorf("ID = %q, quiero cachyos", got)
	}
	if got := fields["ID_LIKE"]; got != "arch linux" {
		t.Errorf("ID_LIKE = %q, quiero \"arch linux\"", got)
	}
	if got := fields["NAME"]; got != "CachyOS Linux" {
		t.Errorf("NAME = %q", got)
	}
}

func TestDetectarFamiliaDebian(t *testing.T) {
	selection, err := Detect(context.Background(), &fakeRunner{run: func(string, []string) ([]byte, error) {
		t.Fatal("no debía sondear comandos con os-release claro")
		return nil, nil
	}}, DetectOptions{OSRelease: []byte("ID=debian\n")})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if selection.Family != FamilyDebian {
		t.Fatalf("familia = %q, quiero %q", selection.Family, FamilyDebian)
	}
	if selection.Backend == nil || selection.Backend.Name() != "dpkg" {
		t.Fatalf("backend = %+v, quiero dpkg", selection.Backend)
	}
	if selection.Source != SourceOSRelease {
		t.Fatalf("origen = %q, quiero %q", selection.Source, SourceOSRelease)
	}
}

func TestDetectarFamiliaArch(t *testing.T) {
	selection, err := Detect(context.Background(), nil, DetectOptions{
		OSRelease: []byte("ID=cachyos\nID_LIKE=arch\n"),
	})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if selection.Family != FamilyArch {
		t.Fatalf("familia = %q, quiero %q", selection.Family, FamilyArch)
	}
	if selection.Backend == nil || selection.Backend.Name() != "pacman" {
		t.Fatalf("backend = %+v, quiero pacman", selection.Backend)
	}
}

func TestDetectarFamiliaDesconocida(t *testing.T) {
	selection, err := Detect(context.Background(), &fakeRunner{run: func(string, []string) ([]byte, error) {
		return nil, errors.New("no existe")
	}}, DetectOptions{OSRelease: []byte("ID=alpine\n")})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if selection.Family != FamilyUnknown {
		t.Fatalf("familia = %q, quiero %q", selection.Family, FamilyUnknown)
	}
	if selection.Backend != nil {
		t.Fatalf("backend = %+v, quiero nil", selection.Backend)
	}
}

func TestDetectarFamiliaPorProbe(t *testing.T) {
	var calls []string
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		calls = append(calls, name)
		if name == "pacman" {
			return []byte("Pacman v7.0.0"), nil
		}
		return nil, errors.New("no existe")
	}}

	selection, err := Detect(context.Background(), runner, DetectOptions{OSRelease: []byte("ID=alpine\n")})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if selection.Family != FamilyArch || selection.Backend.Name() != "pacman" {
		t.Fatalf("selección = %+v, quiero arch/pacman", selection)
	}
	if selection.Source != SourceProbe {
		t.Fatalf("origen = %q, quiero %q", selection.Source, SourceProbe)
	}
	if len(calls) != 2 || calls[0] != "dpkg-query" || calls[1] != "pacman" {
		t.Fatalf("probe = %v, quiero dpkg-query y luego pacman", calls)
	}
}

func TestDetectarOverrideYValorInvalido(t *testing.T) {
	selection, err := Detect(context.Background(), nil, DetectOptions{
		Override:  DistroArch,
		OSRelease: []byte("ID=debian\n"),
	})
	if err != nil {
		t.Fatalf("Detect override: %v", err)
	}
	if selection.Family != FamilyArch || selection.Source != SourceOverride {
		t.Fatalf("selección = %+v, quiero arch por override", selection)
	}

	if _, err := Detect(context.Background(), nil, DetectOptions{Override: "fedora"}); err == nil {
		t.Fatal("un override inválido debe fallar")
	}
}
