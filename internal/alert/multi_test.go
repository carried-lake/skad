package alert

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidarWebhookURL(t *testing.T) {
	for _, raw := range []string{"", "ftp://example.com", "http://", "example.com/hook"} {
		if err := ValidarWebhookURL(raw); err == nil {
			t.Fatalf("ValidarWebhookURL(%q) aceptó una URL inválida", raw)
		}
	}
	for _, raw := range []string{"http://127.0.0.1:9000/hook", "https://wazuh.local/integration"} {
		if err := ValidarWebhookURL(raw); err != nil {
			t.Fatalf("ValidarWebhookURL(%q) = %v", raw, err)
		}
	}
}

func TestMultiEnviaATodos(t *testing.T) {
	var first, second int
	firstServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first++
		w.WriteHeader(http.StatusOK)
	}))
	defer firstServer.Close()
	secondServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		second++
		w.WriteHeader(http.StatusOK)
	}))
	defer secondServer.Close()

	multi := NewMulti(
		NewWebhook(firstServer.URL, "", nil),
		NewWebhook(secondServer.URL, "", nil),
	)
	if len(multi.Channels()) != 2 {
		t.Fatalf("canales = %d", len(multi.Channels()))
	}
	if err := multi.Send(context.Background(), Message{Body: []byte(`{}`), Kind: TipoAlerta}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if first != 1 || second != 1 {
		t.Fatalf("llamadas = %d, %d", first, second)
	}
}

func TestMultiUnCanalCaidoNoBloquea(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	caido := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer caido.Close()

	multi := NewMulti(
		NewWebhook(caido.URL, "", nil),
		NewWebhook(server.URL, "", nil),
	)
	err := multi.Send(context.Background(), Message{Body: []byte(`{}`), Kind: TipoAlerta})
	if err == nil {
		t.Fatalf("esperaba error del canal caído")
	}
	if !called {
		t.Fatal("el canal sano no recibió el evento")
	}
}
