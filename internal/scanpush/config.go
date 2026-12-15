// Package scanpush arma y envía escaneos al servidor central.
package scanpush

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const maxHostLen = 253

var hostPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

// Config es la configuración validada del cliente de push.
type Config struct {
	Enabled bool
	BaseURL string
	Token   string
	Host    string
}

// ConfigFromEnv lee SKAD_SERVER_URL, SKAD_API_KEY y SKAD_HOST. Sin URL el
// push queda deshabilitado; con URL exige token y host explícito.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	cfg := Config{Host: strings.TrimSpace(getenv("SKAD_HOST"))}
	baseURL := strings.TrimSpace(getenv("SKAD_SERVER_URL"))
	if baseURL == "" {
		return cfg, nil
	}

	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Host == "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") {
		return Config{}, fmt.Errorf(
			"scanpush: SKAD_SERVER_URL inválida (%q): usá una URL absoluta http o https",
			baseURL)
	}

	token := strings.TrimSpace(getenv("SKAD_API_KEY"))
	if token == "" {
		return Config{}, fmt.Errorf(
			"scanpush: SKAD_API_KEY vacía: SKAD_SERVER_URL requiere token Bearer")
	}

	host := cfg.Host
	if host == "" {
		return Config{}, fmt.Errorf(
			"scanpush: falta host explícito: usá --host o definí SKAD_HOST")
	}
	if len(host) > maxHostLen || !hostPattern.MatchString(host) {
		return Config{}, fmt.Errorf(
			"scanpush: host %q inválido: usá letras, números, punto, guion o guion bajo",
			host)
	}

	cfg.Enabled = true
	cfg.BaseURL = strings.TrimRight(baseURL, "/")
	cfg.Token = token
	return cfg, nil
}
