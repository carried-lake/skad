package audit

import (
	"testing"
	"time"
)

func testObs(t *testing.T, body string) Observacion {
	t.Helper()
	obs, err := NuevaObservacion("host-1", time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC),
		"puertos", "ss -ltnH", body, "1.0.0", 0)
	if err != nil {
		t.Fatalf("NuevaObservacion: %v", err)
	}
	return obs
}

func TestHashCanonicoEncadenado(t *testing.T) {
	first := testObs(t, "0.0.0.0:23\n")
	first = EncadenarObservacion("", first)
	if first.Hash == "" || first.HashAnterior != "" {
		t.Fatalf("primera observación = %+v", first)
	}
	same := testObs(t, "0.0.0.0:23\n")
	same = EncadenarObservacion("", same)
	if first.Hash != same.Hash {
		t.Fatalf("hash no determinista: %s != %s", first.Hash, same.Hash)
	}

	second := testObs(t, "0.0.0.0:80\n")
	second = EncadenarObservacion(first.Hash, second)
	if second.HashAnterior != first.Hash {
		t.Fatalf("hash_anterior = %q, quiero %q", second.HashAnterior, first.Hash)
	}
	if second.Hash == first.Hash {
		t.Fatal("contenidos distintos no deben compartir hash")
	}

	ev := Evaluacion{Clave: "ev:1:regla:sujeto", EscaneoID: 1, Host: "host-1",
		EvaluadaEn: time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC),
		ControlID:  "A.8.20", ReglaID: "A.8.20:exposicion-red", ReglaVersion: 1,
		CatalogoVersion: CatalogoVersion, Estado: EstadoNoCumple, Cobertura: CoberturaParcial,
		EvidenciaHashes: []string{first.Hash}, Titulo: "expuesto", Sujeto: "sujeto"}
	ev = EncadenarEvaluacion(first.Hash, ev)
	if ev.HashAnterior != first.Hash || ev.Hash == "" {
		t.Fatalf("evaluación encadenada = %+v", ev)
	}
	evAgain := EncadenarEvaluacion(first.Hash, Evaluacion{Clave: ev.Clave, EscaneoID: ev.EscaneoID,
		Host: ev.Host, EvaluadaEn: ev.EvaluadaEn, ControlID: ev.ControlID, ReglaID: ev.ReglaID,
		ReglaVersion: ev.ReglaVersion, CatalogoVersion: ev.CatalogoVersion, Estado: ev.Estado,
		Cobertura: ev.Cobertura, EvidenciaHashes: ev.EvidenciaHashes, Titulo: ev.Titulo, Sujeto: ev.Sujeto})
	if ev.Hash != evAgain.Hash {
		t.Fatalf("hash de evaluación no determinista: %s != %s", ev.Hash, evAgain.Hash)
	}
}

func TestVerificarRotura(t *testing.T) {
	first := EncadenarObservacion("", testObs(t, "0.0.0.0:23\n"))
	second := EncadenarObservacion(first.Hash, testObs(t, "0.0.0.0:80\n"))
	recordFirst := Registro{Tipo: "observacion", ID: 1, Observacion: &first, HashAnterior: first.HashAnterior, Hash: first.Hash}
	recordSecond := Registro{Tipo: "observacion", ID: 2, Observacion: &second, HashAnterior: second.HashAnterior, Hash: second.Hash}

	if rotura := VerificarCadena([]Registro{recordFirst, recordSecond}); rotura != nil {
		t.Fatalf("cadena válida reportó rotura: %+v", rotura)
	}

	tampered := second
	tampered.Salida = "0.0.0.0:9999\n"
	recordTampered := Registro{Tipo: "observacion", ID: 2, Observacion: &tampered, HashAnterior: second.HashAnterior, Hash: second.Hash}
	copia := append([]Registro(nil), recordFirst, recordTampered)
	rotura := VerificarCadena(copia)
	if rotura == nil || rotura.ID != 2 || rotura.Motivo == "" {
		t.Fatalf("rotura = %+v", rotura)
	}
	if copia[1].Observacion.Salida != "0.0.0.0:9999\n" || copia[1].Hash != second.Hash {
		t.Fatalf("la verificación mutó registros: %+v", copia[1])
	}

	deleted := []Registro{recordSecond}
	rotura = VerificarCadena(deleted)
	if rotura == nil || rotura.ID != 2 || rotura.Motivo == "" {
		t.Fatalf("borrado inicial no detectado: %+v", rotura)
	}
}
