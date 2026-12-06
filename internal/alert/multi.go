package alert

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Multi agrupa los canales configurados.
type Multi struct {
	channels []Transport
}

// NewMulti arma el grupo de canales.
func NewMulti(channels ...Transport) Multi {
	return Multi{channels: append([]Transport{}, channels...)}
}

// Channels devuelve los canales en orden de configuración.
func (m Multi) Channels() []Transport {
	return append([]Transport{}, m.channels...)
}

// Send entrega a todos los canales e informa los errores juntos.
func (m Multi) Send(ctx context.Context, msg Message) error {
	var errs []error
	for _, channel := range m.channels {
		if err := channel.Send(ctx, msg); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", channel.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// ValidarWebhookURL exige http o https con host.
func ValidarWebhookURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("webhook: URL inválida (%q): %w", raw, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("webhook: usa http:// o https:// en WATCH_WEBHOOK_URL, recibido %q", raw)
	}
	if parsed.Host == "" {
		return fmt.Errorf("webhook: la URL necesita host (%q)", raw)
	}
	return nil
}
