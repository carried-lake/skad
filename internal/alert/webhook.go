package alert

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// timeoutWebhook es el límite por defecto de una entrega HTTP.
const timeoutWebhook = 10 * time.Second

// maxCuerpoError limita el cuerpo del error que se registra.
const maxCuerpoError = 512

// Webhook entrega eventos por POST HTTP.
type Webhook struct {
	URL    string
	Token  string
	Client *http.Client
}

// NewWebhook arma un emisor webhook; client nil usa el timeout por defecto.
func NewWebhook(url, token string, client *http.Client) Webhook {
	if client == nil {
		client = &http.Client{Timeout: timeoutWebhook}
	}
	return Webhook{URL: url, Token: token, Client: client}
}

// Name identifica el canal en la outbox.
func (w Webhook) Name() string {
	return "webhook"
}

// Send hace POST del mensaje y solo acepta 2xx como entrega.
func (w Webhook) Send(ctx context.Context, msg Message) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, strings.NewReader(string(msg.Body)))
	if err != nil {
		return fmt.Errorf("webhook: armar pedido: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	if w.Token != "" {
		request.Header.Set("Authorization", "Bearer "+w.Token)
	}

	response, err := w.Client.Do(request)
	if err != nil {
		return fmt.Errorf("webhook: enviar: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode >= 200 && response.StatusCode < 300 {
		io.Copy(io.Discard, io.LimitReader(response.Body, maxCuerpoError))
		return nil
	}

	fragment, _ := io.ReadAll(io.LimitReader(response.Body, maxCuerpoError))
	fragment = []byte(strings.TrimSpace(string(fragment)))
	if len(fragment) == 0 {
		return fmt.Errorf("webhook: estado %d", response.StatusCode)
	}
	return fmt.Errorf("webhook: estado %d: %s", response.StatusCode, fragment)
}
