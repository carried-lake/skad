package watch

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/alert"
)

// Config reúne las variables y flags del modo watch.
type Config struct {
	Interval        time.Duration
	SummaryHour     int
	ShutdownTimeout time.Duration
	MaxDeliveries   int
	WebhookURL      string
	WebhookToken    string
	SyslogAddr      string
}

// DefaultConfig devuelve los valores documentados para watch.
func DefaultConfig() Config {
	return Config{
		Interval:        time.Hour,
		SummaryHour:     8,
		ShutdownTimeout: 10 * time.Second,
		MaxDeliveries:   100,
	}
}

// ConfigFromEnv parsea el entorno sin exigir canales; los flags y Validate
// completan la decisión de arranque.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	cfg := DefaultConfig()
	var errs []error

	if raw := strings.TrimSpace(getenv("WATCH_INTERVAL")); raw != "" {
		if value, err := parseDuration("WATCH_INTERVAL", raw); err != nil {
			errs = append(errs, err)
		} else {
			cfg.Interval = value
		}
	}
	if raw := strings.TrimSpace(getenv("WATCH_SUMMARY_HOUR")); raw != "" {
		if value, err := parseHour("WATCH_SUMMARY_HOUR", raw); err != nil {
			errs = append(errs, err)
		} else {
			cfg.SummaryHour = value
		}
	}
	if raw := strings.TrimSpace(getenv("WATCH_SHUTDOWN_TIMEOUT")); raw != "" {
		if value, err := parseDuration("WATCH_SHUTDOWN_TIMEOUT", raw); err != nil {
			errs = append(errs, err)
		} else {
			cfg.ShutdownTimeout = value
		}
	}
	if raw := strings.TrimSpace(getenv("WATCH_MAX_DELIVERIES")); raw != "" {
		if value, err := parsePositiveInt("WATCH_MAX_DELIVERIES", raw); err != nil {
			errs = append(errs, err)
		} else {
			cfg.MaxDeliveries = value
		}
	}

	cfg.WebhookURL = strings.TrimSpace(getenv("WATCH_WEBHOOK_URL"))
	cfg.WebhookToken = strings.TrimSpace(getenv("WATCH_WEBHOOK_TOKEN"))
	cfg.SyslogAddr = strings.TrimSpace(getenv("WATCH_SYSLOG_ADDR"))
	if err := validateChannels(cfg); err != nil {
		errs = append(errs, err)
	}

	return cfg, errors.Join(errs...)
}

// Validate revisa la configuración final después de aplicar los flags.
func (c Config) Validate() error {
	var errs []error
	if c.Interval <= 0 {
		errs = append(errs, fmt.Errorf("config: WATCH_INTERVAL debe ser una duración positiva, recibido %s", c.Interval))
	}
	if c.SummaryHour < 0 || c.SummaryHour > 23 {
		errs = append(errs, fmt.Errorf("config: WATCH_SUMMARY_HOUR debe estar entre 0 y 23, recibido %d", c.SummaryHour))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, fmt.Errorf("config: WATCH_SHUTDOWN_TIMEOUT debe ser una duración positiva, recibido %s", c.ShutdownTimeout))
	}
	if c.MaxDeliveries <= 0 {
		errs = append(errs, fmt.Errorf("config: WATCH_MAX_DELIVERIES debe ser mayor que 0, recibido %d", c.MaxDeliveries))
	}
	if strings.TrimSpace(c.WebhookURL) == "" && strings.TrimSpace(c.SyslogAddr) == "" {
		errs = append(errs, errors.New("config: watch necesita WATCH_WEBHOOK_URL o WATCH_SYSLOG_ADDR"))
	}
	if err := validateChannels(c); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func validateChannels(cfg Config) error {
	var errs []error
	if cfg.WebhookURL != "" {
		if err := alert.ValidarWebhookURL(cfg.WebhookURL); err != nil {
			errs = append(errs, fmt.Errorf("config: WATCH_WEBHOOK_URL: %w", err))
		}
	}
	if cfg.SyslogAddr != "" {
		if _, _, err := alert.ParseSyslogAddr(cfg.SyslogAddr); err != nil {
			errs = append(errs, fmt.Errorf("config: WATCH_SYSLOG_ADDR: %w", err))
		}
	}
	return errors.Join(errs...)
}

func parseDuration(name, raw string) (time.Duration, error) {
	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("config: %s inválido (%q): usa una duración como 1h o 30m", name, raw)
	}
	if value <= 0 {
		return 0, fmt.Errorf("config: %s debe ser positivo, recibido %q", name, raw)
	}
	return value, nil
}

func parseHour(name, raw string) (int, error) {
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 || value > 23 {
		return 0, fmt.Errorf("config: %s debe ser un entero entre 0 y 23, recibido %q", name, raw)
	}
	return value, nil
}

func parsePositiveInt(name, raw string) (int, error) {
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("config: %s debe ser mayor que 0, recibido %q", name, raw)
	}
	return value, nil
}
