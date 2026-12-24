package config

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/fabian/skad/internal/cvesources"
	"github.com/joho/godotenv"
)

type Config struct {
	DatabaseURL       string
	ServerPort        string
	ServerBind        string
	APIKey            string
	PanelEnabled      bool
	PanelCookieSecure bool
	PanelSince        *time.Time
	HostStaleAfter    time.Duration
	Timezone          *time.Location
	HNMaxItems        int
	HNWorkers         int
	HNRPS             float64
	SyncInterval      string
	NVDAPIKey         string
	CVESyncInterval   string
	CVESyncDays       int
	ShutdownTimeout   string
	LogLevel          string
	LogDir            string
	CIRCLBaseURL      string
	CNABaseURL        string
	EUVDBaseURL       string
	CVESourceTimeout  time.Duration
	CVESourceCacheTTL time.Duration
	CVESourceOrder    []string
}

// Load carga la configuración, exige DATABASE_URL y valida los valores que
// afectan el arranque de la API.
func Load() (*Config, error) {
	cfg, err := LoadOptional()
	if err != nil {
		return nil, err
	}
	if cfg.DatabaseURL == "" {
		return nil, errors.New("config: DATABASE_URL no está definida en el entorno")
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadOptional carga la configuración sin exigir DATABASE_URL. La usan los
// comandos de demo (`inventory` y `tui`), que pueden trabajar con fixtures.
// Los valores con formato inválido igual fallan para no arrancar con defaults
// silenciosos.
func LoadOptional() (*Config, error) {
	_ = godotenv.Load()

	var errs []error

	hnMaxItems, err := getEnvInt("HN_MAX_ITEMS", 50)
	if err != nil {
		errs = append(errs, err)
	}
	hnWorkers, err := getEnvInt("HN_WORKERS", 8)
	if err != nil {
		errs = append(errs, err)
	}
	hnRPS, err := getEnvFloat("HN_RPS", 5)
	if err != nil {
		errs = append(errs, err)
	}
	cveSyncDays, err := getEnvInt("CVE_SYNC_DAYS", 7)
	if err != nil {
		errs = append(errs, err)
	}
	panelEnabled, err := getEnvBool("PANEL_ENABLED", false)
	if err != nil {
		errs = append(errs, err)
	}
	panelCookieSecure, err := getEnvBool("PANEL_COOKIE_SECURE", false)
	if err != nil {
		errs = append(errs, err)
	}

	timezone, panelSince, err := cargarZonaYPanelSince()
	if err != nil {
		errs = append(errs, err)
	}
	hostStaleAfter, err := getEnvDuration("HOST_STALE_AFTER", 24*time.Hour)
	if err != nil {
		errs = append(errs, err)
	}

	sourceTimeout, err := getEnvDuration("CVE_SOURCE_TIMEOUT", 20*time.Second)
	if err != nil {
		errs = append(errs, err)
	}
	sourceTTL, err := getEnvDuration("CVE_SOURCE_CACHE_TTL", cvesources.DefaultTTL)
	if err != nil {
		errs = append(errs, err)
	}

	cfg := &Config{
		DatabaseURL:       getEnv("DATABASE_URL", ""),
		ServerPort:        getEnv("SERVER_PORT", "8080"),
		ServerBind:        getEnv("SERVER_BIND", ""),
		APIKey:            getEnv("API_KEY", ""),
		PanelEnabled:      panelEnabled,
		PanelCookieSecure: panelCookieSecure,
		PanelSince:        panelSince,
		HostStaleAfter:    hostStaleAfter,
		Timezone:          timezone,
		HNMaxItems:        hnMaxItems,
		HNWorkers:         hnWorkers,
		HNRPS:             hnRPS,
		SyncInterval:      getEnv("SYNC_INTERVAL", "1h"),
		NVDAPIKey:         getEnv("NVD_API_KEY", ""),
		CVESyncInterval:   getEnv("CVE_SYNC_INTERVAL", "6h"),
		CVESyncDays:       cveSyncDays,
		ShutdownTimeout:   getEnv("SHUTDOWN_TIMEOUT", "10s"),
		LogLevel:          getEnv("LOG_LEVEL", "info"),
		LogDir:            getEnv("LOG_DIR", "logs"),
		CIRCLBaseURL:      getEnv("CIRCL_BASE_URL", cvesources.DefaultCIRCLURL),
		CNABaseURL:        getEnv("CNA_BASE_URL", cvesources.DefaultCVEOrgURL),
		EUVDBaseURL:       getEnv("EUVD_BASE_URL", cvesources.DefaultEUVDURL),
		CVESourceTimeout:  sourceTimeout,
		CVESourceCacheTTL: sourceTTL,
		CVESourceOrder:    parseSourceOrder(getEnv("CVE_SOURCE_ORDER", "")),
	}

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return cfg, nil
}

// validate revisa los valores que el resto del programa asume válidos. Un
// scheduler con intervalo inválido o un puerto imposible deben fallar al
// arrancar, no degradar en silencio.
func (c *Config) validate() error {
	var errs []error

	if c.ServerPort == "" {
		errs = append(errs, errors.New("config: SERVER_PORT no puede estar vacío"))
	} else if port, err := strconv.Atoi(c.ServerPort); err != nil || port < 1 || port > 65535 {
		errs = append(errs, fmt.Errorf("config: SERVER_PORT inválido (%q): debe ser un puerto entre 1 y 65535", c.ServerPort))
	}

	if c.HNMaxItems <= 0 {
		errs = append(errs, fmt.Errorf("config: HN_MAX_ITEMS debe ser mayor que 0, recibido %d", c.HNMaxItems))
	}
	if c.HNWorkers <= 0 {
		errs = append(errs, fmt.Errorf("config: HN_WORKERS debe ser mayor que 0, recibido %d", c.HNWorkers))
	}
	if math.IsNaN(c.HNRPS) || math.IsInf(c.HNRPS, 0) || c.HNRPS <= 0 {
		errs = append(errs, fmt.Errorf("config: HN_RPS debe ser un número mayor que 0, recibido %v", c.HNRPS))
	}
	if c.CVESyncDays <= 0 {
		errs = append(errs, fmt.Errorf("config: CVE_SYNC_DAYS debe ser mayor que 0, recibido %d", c.CVESyncDays))
	}

	for _, item := range []struct {
		clave string
		valor string
	}{
		{"CIRCL_BASE_URL", c.CIRCLBaseURL},
		{"CNA_BASE_URL", c.CNABaseURL},
		{"EUVD_BASE_URL", c.EUVDBaseURL},
	} {
		parsed, err := url.Parse(strings.TrimSpace(item.valor))
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			errs = append(errs, fmt.Errorf(
				"config: %s debe ser una URL absoluta http o https, recibido %q", item.clave, item.valor))
		}
	}
	if c.CVESourceTimeout <= 0 || c.CVESourceTimeout > 120*time.Second {
		errs = append(errs, fmt.Errorf(
			"config: CVE_SOURCE_TIMEOUT debe estar entre 1s y 120s, recibido %s", c.CVESourceTimeout))
	}
	if c.CVESourceCacheTTL <= 0 {
		errs = append(errs, fmt.Errorf(
			"config: CVE_SOURCE_CACHE_TTL debe ser positivo, recibido %s", c.CVESourceCacheTTL))
	}
	errs = append(errs, validarOrdenFuentes(c.CVESourceOrder)...)

	if c.PanelEnabled && strings.TrimSpace(c.APIKey) == "" {
		errs = append(errs, errors.New(
			"config: PANEL_ENABLED=true exige API_KEY no vacía: sin credencial el panel quedaría abierto"))
	}
	if c.HostStaleAfter <= 0 {
		errs = append(errs, fmt.Errorf(
			"config: HOST_STALE_AFTER debe ser una duración positiva, recibido %s", c.HostStaleAfter))
	}

	for _, item := range []struct {
		clave string
		valor string
	}{
		{"SYNC_INTERVAL", c.SyncInterval},
		{"CVE_SYNC_INTERVAL", c.CVESyncInterval},
	} {
		raw := strings.TrimSpace(item.valor)
		if raw == "" {
			// Vacío desactiva el scheduler de ese tipo.
			continue
		}
		d, err := time.ParseDuration(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("config: %s inválido (%q): usa una duración como 1h o 30m", item.clave, item.valor))
			continue
		}
		if d <= 0 {
			errs = append(errs, fmt.Errorf("config: %s debe ser positivo, recibido %q", item.clave, item.valor))
		}
	}

	return errors.Join(errs...)
}

// cargarZonaYPanelSince resuelve TZ (default America/Santiago) y PANEL_SINCE.
// PANEL_SINCE es una fecha sin hora; se interpreta al inicio del día en TZ.
func cargarZonaYPanelSince() (*time.Location, *time.Time, error) {
	tzName := strings.TrimSpace(getEnv("TZ", ""))
	if tzName == "" {
		tzName = "America/Santiago"
	}
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		return time.UTC, nil, fmt.Errorf("config: TZ inválido (%q): usa una zona IANA como America/Santiago", tzName)
	}

	raw := strings.TrimSpace(getEnv("PANEL_SINCE", ""))
	if raw == "" {
		return loc, nil, nil
	}
	fecha, err := time.ParseInLocation("2006-01-02", raw, loc)
	if err != nil {
		return loc, nil, fmt.Errorf("config: PANEL_SINCE inválido (%q): usa el formato YYYY-MM-DD", raw)
	}
	return loc, &fecha, nil
}

func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

// parseSourceOrder separa CVE_SOURCE_ORDER; vacío usa el orden por defecto.
func parseSourceOrder(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return append([]string{}, cvesources.DefaultOrder...)
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if value := strings.ToLower(strings.TrimSpace(part)); value != "" {
			out = append(out, value)
		}
	}
	return out
}

// validarOrdenFuentes rechaza fuentes desconocidas y duplicados.
func validarOrdenFuentes(order []string) []error {
	if len(order) == 0 {
		return []error{errors.New("config: CVE_SOURCE_ORDER no puede quedar vacío")}
	}
	known := map[string]bool{
		cvesources.SourceCIRCL: true,
		cvesources.SourceNVD:   true,
		cvesources.SourceEUVD:  true,
	}
	var errs []error
	seen := make(map[string]bool, len(order))
	for _, name := range order {
		if !known[name] {
			errs = append(errs, fmt.Errorf(
				"config: CVE_SOURCE_ORDER contiene una fuente desconocida (%q); usa circl, nvd o euvd", name))
			continue
		}
		if seen[name] {
			errs = append(errs, fmt.Errorf(
				"config: CVE_SOURCE_ORDER repite la fuente %q", name))
			continue
		}
		seen[name] = true
	}
	return errs
}

func getEnvDuration(key string, fallback time.Duration) (time.Duration, error) {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil {
		return fallback, fmt.Errorf("config: %s debe ser una duración como 20s o 24h, recibido %q", key, value)
	}
	return parsed, nil
}

func getEnvInt(key string, fallback int) (int, error) {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return fallback, fmt.Errorf("config: %s debe ser un entero, recibido %q", key, value)
	}
	return parsed, nil
}

func getEnvFloat(key string, fallback float64) (float64, error) {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	if err != nil {
		return fallback, fmt.Errorf("config: %s debe ser un número, recibido %q", key, value)
	}
	return parsed, nil
}

func getEnvBool(key string, fallback bool) (bool, error) {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(strings.TrimSpace(value))
	if err != nil {
		return fallback, fmt.Errorf("config: %s debe ser true o false, recibido %q", key, value)
	}
	return parsed, nil
}
