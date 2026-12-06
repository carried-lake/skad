package main

import (
	"fmt"
	"strings"

	"github.com/fabian/api-noticias-y-cves/internal/discovery"
)

// resolveDistro aplica flag, DISTRO y el default auto.
func resolveDistro(flagValue string, getenv func(string) string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(flagValue))
	if value == "" {
		value = strings.ToLower(strings.TrimSpace(getenv("DISTRO")))
	}
	if value == "" {
		value = discovery.DistroAuto
	}
	switch value {
	case discovery.DistroAuto, discovery.DistroDebian, discovery.DistroArch, discovery.DistroWindows:
		return value, nil
	default:
		return "", fmt.Errorf("--distro/DISTRO inválido: %q (valores: auto, debian, arch, windows)", value)
	}
}
