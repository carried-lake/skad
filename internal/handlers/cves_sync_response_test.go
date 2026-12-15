package handlers

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestCVESyncRespondeFuentes(t *testing.T) {
	report := SyncResponse{
		Sincronizados: 12,
		Fuentes:       map[string]int{"circl": 7, "nvd": 12},
		Degradado:     true,
		Avisos:        []string{"fuente euvd no disponible"},
	}

	recorder := httptest.NewRecorder()
	writeSyncResponse(recorder, report)

	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("JSON inválido: %v", err)
	}
	if body["sincronizados"] != float64(12) {
		t.Errorf("sincronizados = %v", body["sincronizados"])
	}
	fuentes, ok := body["fuentes"].(map[string]any)
	if !ok || fuentes["circl"] != float64(7) {
		t.Errorf("fuentes = %v", body["fuentes"])
	}
	if body["degradado"] != true {
		t.Errorf("degradado = %v", body["degradado"])
	}

	// Un cliente viejo que solo lee el contador debe seguir funcionando.
	var legacy struct {
		Sincronizados int `json:"sincronizados"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &legacy); err != nil {
		t.Fatalf("cliente legado: %v", err)
	}
	if legacy.Sincronizados != 12 {
		t.Errorf("legacy sincronizados = %d", legacy.Sincronizados)
	}
}
