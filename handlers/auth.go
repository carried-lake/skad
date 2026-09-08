package handlers

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// RequireAuth protege los métodos que mutan estado (todo lo que no sea GET,
// HEAD u OPTIONS) exigiendo una API key por header `Authorization: Bearer <key>`.
// Si la API key no está configurada, bloquea esos métodos con 503 para evitar
// dejar los endpoints expuestos por accidente.
func RequireAuth(apiKey string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next(w, r)
			return
		}

		if !validAPIKey(apiKey, r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
			http.Error(w, "No autorizado", http.StatusUnauthorized)
			return
		}

		next(w, r)
	}
}

func validAPIKey(apiKey string, r *http.Request) bool {
	if apiKey == "" {
		return false
	}

	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if len(auth) < len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return false
	}

	token := auth[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(token), []byte(apiKey)) == 1
}
