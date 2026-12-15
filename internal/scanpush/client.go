package scanpush

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/fabian/skad/internal/ingest"
)

// DefaultTimeout acota cada request de push sin reintentos automáticos.
const DefaultTimeout = 10 * time.Second

// HTTPError reporta un status distinto de 200 del servidor.
type HTTPError struct {
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("scanpush: el servidor respondió %d", e.StatusCode)
	}
	return fmt.Sprintf("scanpush: el servidor respondió %d: %s", e.StatusCode, e.Body)
}

// Client envía escaneos al servidor central.
type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

// NewClient construye un cliente con timeout de 10 s.
func NewClient(cfg Config) *Client {
	return &Client{
		BaseURL:    strings.TrimRight(cfg.BaseURL, "/"),
		Token:      cfg.Token,
		HTTPClient: &http.Client{Timeout: DefaultTimeout},
	}
}

// Push hace POST /api/scans y devuelve el resumen de ingestión.
func (c *Client) Push(ctx context.Context, payload ingest.Payload) (ingest.Result, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return ingest.Result{}, fmt.Errorf("scanpush: serializar payload: %w", err)
	}
	target := strings.TrimRight(c.BaseURL, "/") + "/api/scans"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target,
		bytes.NewReader(body))
	if err != nil {
		return ingest.Result{}, fmt.Errorf("scanpush: armar request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.Token)

	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: DefaultTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return ingest.Result{}, fmt.Errorf("scanpush: enviar escaneo: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return ingest.Result{}, &HTTPError{
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(string(raw)),
		}
	}

	var result ingest.Result
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return ingest.Result{}, fmt.Errorf("scanpush: leer respuesta: %w", err)
	}
	return result, nil
}
