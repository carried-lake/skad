package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
)

// maxBodyBytes acota el cuerpo de los POST que crean registros. Un payload de
// noticia o CVE normal pesa unos pocos KB; 1 MiB deja margen sin permitir que
// un cliente mande cientos de MB.
const maxBodyBytes int64 = 1 << 20

// decodificarJSON limita el body y distingue un JSON inválido (400) de un
// cuerpo que supera el límite (413).
func decodificarJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)

	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "Cuerpo de la petición demasiado grande (máximo 1 MiB)", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "JSON inválido", http.StatusBadRequest)
		return false
	}
	return true
}
