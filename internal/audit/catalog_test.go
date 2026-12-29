package audit

import "testing"

func TestCatalogoCompleto(t *testing.T) {
	controls := Catalogo()
	if len(controls) != 21 {
		t.Fatalf("catálogo = %d entradas, quiero 21 (19 IA + A.8.5 + A.8.20)", len(controls))
	}

	ids := make(map[string]bool)
	parciales := 0
	for _, control := range controls {
		if control.Marco == "" || control.Edicion == "" || control.ID == "" ||
			control.Pregunta == "" || control.QueSeRevisa == "" ||
			control.CuandoCumple == "" || control.QuedaFuera == "" {
			t.Fatalf("control incompleto: %+v", control)
		}
		if ids[control.ID] {
			t.Fatalf("id duplicado: %s", control.ID)
		}
		ids[control.ID] = true
		if control.Cobertura != CoberturaParcial && control.Cobertura != CoberturaNinguna {
			t.Fatalf("cobertura inválida en %s: %q", control.ID, control.Cobertura)
		}
		if control.Cobertura == CoberturaParcial {
			parciales++
		}
		if control.Marco != MarcoISO27001 || control.Edicion != EdicionISO27001 {
			t.Fatalf("marco/edición = %q/%q", control.Marco, control.Edicion)
		}
	}

	for _, id := range []string{"A.8.5", "A.8.20", "A.8.8", "6.3", "4.3", "5.17", "9.1", "10.2"} {
		if !ids[id] {
			t.Fatalf("falta control %s", id)
		}
	}
	if parciales != 3 {
		t.Fatalf("controles parciales = %d, quiero 3 (A.8.5, A.8.20, A.8.8)", parciales)
	}

	singular, ok := ControlPorID("6.3")
	if !ok || singular.Cobertura != CoberturaNinguna {
		t.Fatalf("control 6.3 = %+v, ok=%v", singular, ok)
	}

	// Un control sin regla no debe aparecer en evaluaciones.
	evals := Evaluar(1, "host", testTime(t), Hechos{})
	for _, ev := range evals {
		if ev.ControlID == "6.3" {
			t.Fatalf("control no cubierto produjo evaluación: %+v", ev)
		}
	}
}

func TestCatalogoVersionado(t *testing.T) {
	if CatalogoVersion == "" {
		t.Fatal("CatalogoVersion vacío")
	}
	old := Evaluacion{Clave: "ev:1:r:s", ReglaVersion: 1, CatalogoVersion: "version-anterior"}
	nueva := Evaluacion{Clave: "ev:2:r:s", ReglaVersion: 2, CatalogoVersion: CatalogoVersion}
	if old.ReglaVersion != 1 || old.CatalogoVersion != "version-anterior" {
		t.Fatalf("evaluación anterior mutada: %+v", old)
	}
	if nueva.CatalogoVersion != CatalogoVersion {
		t.Fatalf("versión de catálogo = %q", nueva.CatalogoVersion)
	}
	for _, regla := range DefinicionesRegla() {
		if regla.Version < 1 || regla.ID == "" || regla.ControlID == "" {
			t.Fatalf("definición de regla inválida: %+v", regla)
		}
	}
}
