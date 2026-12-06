package main

import (
	"flag"
	"strings"
	"testing"
)

func TestResolveDistroFlagGana(t *testing.T) {
	getenv := func(key string) string {
		if key == "DISTRO" {
			return "debian"
		}
		return ""
	}

	got, err := resolveDistro("arch", getenv)
	if err != nil {
		t.Fatalf("resolveDistro: %v", err)
	}
	if got != "arch" {
		t.Fatalf("distro = %q, quiero arch (el flag gana)", got)
	}

	got, err = resolveDistro("", getenv)
	if err != nil || got != "debian" {
		t.Fatalf("distro desde DISTRO = %q (%v), quiero debian", got, err)
	}

	got, err = resolveDistro("", func(string) string { return "" })
	if err != nil || got != "auto" {
		t.Fatalf("distro por defecto = %q (%v), quiero auto", got, err)
	}
}

func TestResolveDistroInvalido(t *testing.T) {
	_, err := resolveDistro("fedora", func(string) string { return "" })
	if err == nil {
		t.Fatal("un valor inválido debe fallar")
	}
	for _, needle := range []string{"--distro", "DISTRO", "debian", "arch"} {
		if !strings.Contains(err.Error(), needle) {
			t.Fatalf("error = %q, debe nombrar %q", err, needle)
		}
	}
}

func TestCatalogExplicitoSoloConFlag(t *testing.T) {
	parse := func(args ...string) bool {
		fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
		demoOptions(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatalf("Parse: %v", err)
		}
		return flagWasSet(fs, "catalog")
	}

	if !parse("--catalog", "/tmp/catalog.json") {
		t.Fatal("--catalog explícito no quedó marcado")
	}
	if parse() {
		t.Fatal("sin --catalog no debe marcarse como explícito")
	}
}
