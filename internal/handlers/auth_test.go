package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequireAuth(t *testing.T) {
	const key = "secreto"

	ok := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}

	cases := []struct {
		name   string
		apiKey string
		method string
		header string
		want   int
	}{
		{"get público sin key", key, http.MethodGet, "", http.StatusOK},
		{"get público con key vacía", "", http.MethodGet, "", http.StatusOK},
		{"post con key correcta", key, http.MethodPost, "Bearer " + key, http.StatusOK},
		{"post sin header", key, http.MethodPost, "", http.StatusUnauthorized},
		{"post con key incorrecta", key, http.MethodPost, "Bearer otra", http.StatusUnauthorized},
		{"post con prefijo distinto", key, http.MethodPost, "Token " + key, http.StatusUnauthorized},
		{"post sin API key configurada", "", http.MethodPost, "Bearer " + key, http.StatusServiceUnavailable},
		{"post sin header con API key vacía", "", http.MethodPost, "", http.StatusServiceUnavailable},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(c.method, "/", nil)
			if c.header != "" {
				r.Header.Set("Authorization", c.header)
			}
			w := httptest.NewRecorder()

			RequireAuth(c.apiKey, ok)(w, r)

			if w.Code != c.want {
				t.Fatalf("código = %d, want %d", w.Code, c.want)
			}
		})
	}
}
