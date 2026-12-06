package main

import (
	"fmt"
	"regexp"
	"strings"
)

const maxHostLen = 253

var hostPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

// resolveScanHost usa el override o el hostname del sistema y valida el formato.
func resolveScanHost(raw string, hostname func() (string, error)) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" {
		name, err := hostname()
		if err != nil {
			return "", fmt.Errorf("host: no se pudo leer el hostname: %w", err)
		}
		host = strings.TrimSpace(name)
	}
	if len(host) > maxHostLen || !hostPattern.MatchString(host) {
		return "", fmt.Errorf("host inválido %q: usá letras, números, punto, guion o guion bajo (máximo %d)", host, maxHostLen)
	}
	return host, nil
}
