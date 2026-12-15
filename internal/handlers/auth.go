package handlers

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// RequireAuth protege los métodos que mutan estado (todo lo que no sea GET,
// HEAD u OPTIONS) exigiendo una API key por header `Authorization: Bearer <key>`.
// Si la API key no está configurada, responde 503: el fallo es del servidor y
// no debe confundirse con un token inválido del cliente. Con la API key
// configurada, un token ausente o incorrecto responde 401.
func RequireAuth(apiKey string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next(w, r)
			return
		}

		if apiKey == "" {
			http.Error(w, "Servicio no disponible: API_KEY no configurada", http.StatusServiceUnavailable)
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
	token, ok := bearerToken(r)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(apiKey)) == 1
}

func bearerToken(r *http.Request) (string, bool) {
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if len(auth) < len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return "", false
	}
	return auth[len(prefix):], true
}
