package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/joho/godotenv"
)

type Config struct {
	DatabaseURL     string
	ServerPort      string
	ServerBind      string
	APIKey          string
	PanelEnabled    bool
	PanelSince      *time.Time
	Timezone        *time.Location
	HNMaxItems      int
	HNWorkers       int
	HNRPS           float64
	SyncInterval    string
	NVDAPIKey       string
	CVESyncInterval string
	CVESyncDays     int
	ShutdownTimeout string
	LogLevel        string
	LogDir          string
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

	timezone, panelSince, err := cargarZonaYPanelSince()
	if err != nil {
		errs = append(errs, err)
	}

	cfg := &Config{
		DatabaseURL:     getEnv("DATABASE_URL", ""),
		ServerPort:      getEnv("SERVER_PORT", "8080"),
		ServerBind:      getEnv("SERVER_BIND", ""),
		APIKey:          getEnv("API_KEY", ""),
		PanelEnabled:    panelEnabled,
		PanelSince:      panelSince,
		Timezone:        timezone,
		HNMaxItems:      hnMaxItems,
		HNWorkers:       hnWorkers,
		HNRPS:           hnRPS,
		SyncInterval:    getEnv("SYNC_INTERVAL", "1h"),
		NVDAPIKey:       getEnv("NVD_API_KEY", ""),
		CVESyncInterval: getEnv("CVE_SYNC_INTERVAL", "6h"),
		CVESyncDays:     cveSyncDays,
		ShutdownTimeout: getEnv("SHUTDOWN_TIMEOUT", "10s"),
		LogLevel:        getEnv("LOG_LEVEL", "info"),
		LogDir:          getEnv("LOG_DIR", "logs"),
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

	if c.PanelEnabled && !esLoopback(c.ServerBind) {
		errs = append(errs, fmt.Errorf(
			"config: PANEL_ENABLED=true exige SERVER_BIND en loopback (127.0.0.1 o ::1), recibido %q: el panel quedaría expuesto sin auth",
			c.ServerBind))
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

// esLoopback acepta una IP de loopback (127.0.0.0/8 o ::1), su forma con
// corchetes para IPv6, y "localhost".
func esLoopback(bind string) bool {
	bind = strings.TrimSpace(bind)
	if bind == "" {
		return false
	}
	if strings.EqualFold(bind, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(bind, "[]"))
	return ip != nil && ip.IsLoopback()
}
