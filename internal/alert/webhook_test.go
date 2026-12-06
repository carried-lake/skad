package alert

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebhookEnviaJSON(t *testing.T) {
	var (
		method string
		path   string
		ctype  string
		auth   string
		body   []byte
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		path = r.URL.Path
		ctype = r.Header.Get("Content-Type")
		auth = r.Header.Get("Authorization")
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	webhook := NewWebhook(server.URL+"/hook", "", nil)
	msg := Message{Body: []byte(`{"schema":"scanner.event/v1"}`), Kind: TipoAlerta}
	if err := webhook.Send(context.Background(), msg); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if method != http.MethodPost || path != "/hook" {
		t.Fatalf("método/ruta = %s %s", method, path)
	}
	if ctype != "application/json" {
		t.Fatalf("Content-Type = %q", ctype)
	}
	if auth != "" {
		t.Fatalf("Authorization = %q, quiero vacío", auth)
	}
	if string(body) != string(msg.Body) {
		t.Fatalf("body = %q", body)
	}
	if webhook.Name() != "webhook" {
		t.Fatalf("nombre = %q", webhook.Name())
	}
}

func TestWebhookToken(t *testing.T) {
	var auth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	webhook := NewWebhook(server.URL, "s3creto", nil)
	if err := webhook.Send(context.Background(), Message{Body: []byte(`{}`), Kind: TipoAlerta}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if auth != "Bearer s3creto" {
		t.Fatalf("Authorization = %q", auth)
	}
}

func TestWebhookErrorNoFiltraToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, strings.Repeat("x", 600))
	}))
	defer server.Close()

	webhook := NewWebhook(server.URL, "s3creto", nil)
	err := webhook.Send(context.Background(), Message{Body: []byte(`{}`), Kind: TipoAlerta})
	if err == nil {
		t.Fatal("esperaba error")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("error = %v, quiero el código", err)
	}
	if strings.Contains(err.Error(), "s3creto") {
		t.Fatalf("el error filtra el token: %v", err)
	}
	fragment := strings.Count(err.Error(), "x")
	if fragment == 0 || fragment > 512 {
		t.Fatalf("fragmento del cuerpo = %d caracteres", fragment)
	}
}

func TestWebhookTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(80 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	webhook := NewWebhook(server.URL, "", &http.Client{Timeout: 10 * time.Millisecond})
	if err := webhook.Send(context.Background(), Message{Body: []byte(`{}`), Kind: TipoAlerta}); err == nil {
		t.Fatal("esperaba timeout")
	}
}
