package audit

import (
	"reflect"
	"testing"
)

func TestEvaluacionContrato(t *testing.T) {
	hechos := Hechos{
		Puertos: &ChequeoPuertos{ObservacionHash: "hash-a", Completa: true},
		SSH:     &ChequeoSSH{ObservacionHash: "hash-ssh", Revisado: true, Fuente: "lastlog"},
		CVEs: []HechoCVE{{
			Clave: "cve:CVE-2026-0001:apache2", CVEID: "CVE-2026-0001", Producto: "apache2",
			VersionInstalada: "2.4.68", VersionCorregida: "2.4.69", Estado: "afecta",
			Fuente: "osv", ObservacionHash: "hash-b",
		}},
	}
	primera := Evaluar(7, "host-1", testTime(t), hechos)
	segunda := Evaluar(7, "host-1", testTime(t), hechos)
	if !reflect.DeepEqual(primera, segunda) {
		t.Fatalf("evaluación no determinista:\n%+v\n%+v", primera, segunda)
	}
	if len(primera) != 3 {
		t.Fatalf("evaluaciones = %d, quiero 3 (A.8.20, A.8.5, A.8.8)", len(primera))
	}
	for _, ev := range primera {
		if ev.EscaneoID != 7 || ev.Host != "host-1" || !ev.EvaluadaEn.Equal(testTime(t)) {
			t.Fatalf("metadatos = %+v", ev)
		}
		if ev.ReglaID == "" || ev.ReglaVersion != 1 || ev.CatalogoVersion != CatalogoVersion {
			t.Fatalf("versiones = %+v", ev)
		}
		if ev.Clave != ClaveEvaluacion(7, ev.ReglaID, ev.Sujeto) {
			t.Fatalf("clave = %q", ev.Clave)
		}
		if len(ev.EvidenciaHashes) == 0 || ev.Titulo == "" || ev.Sujeto == "" {
			t.Fatalf("evaluación incompleta: %+v", ev)
		}
	}
	cumple := buscarEvaluacion(t, primera, "A.8.20")
	if cumple.Estado != EstadoCumple || cumple.Cobertura != CoberturaParcial {
		t.Fatalf("cumple parcial = %+v", cumple)
	}

	// Cambiar solo la presentación/hash de la observación no cambia el veredicto.
	presentacion := hechos
	presentacion.Puertos = &ChequeoPuertos{ObservacionHash: "hash-distinto", Completa: true}
	otra := Evaluar(7, "host-1", testTime(t), presentacion)
	if buscarEvaluacion(t, otra, "A.8.20").Estado != cumple.Estado {
		t.Fatalf("la presentación cambió el veredicto: %+v", otra)
	}
}

func TestReglaVersionada(t *testing.T) {
	hechos := Hechos{Puertos: &ChequeoPuertos{ObservacionHash: "h", Completa: true}}
	vieja := EvaluarConOpciones(7, "host-1", testTime(t), hechos, Opciones{
		CatalogoVersion: "catalogo-v1",
		Versiones:       map[string]int{"A.8.20:exposicion-red": 1},
	})
	if len(vieja) == 0 {
		t.Fatal("sin evaluaciones viejas")
	}
	anterior := vieja[0]

	nueva := EvaluarConOpciones(7, "host-1", testTime(t), hechos, Opciones{
		CatalogoVersion: "catalogo-v2",
		Versiones:       map[string]int{"A.8.20:exposicion-red": 2},
	})
	if len(nueva) == 0 {
		t.Fatal("sin evaluaciones nuevas")
	}
	if nueva[0].ReglaVersion != 2 || nueva[0].CatalogoVersion != "catalogo-v2" {
		t.Fatalf("nueva = %+v", nueva[0])
	}
	if anterior.ReglaVersion != 1 || anterior.CatalogoVersion != "catalogo-v1" {
		t.Fatalf("la evaluación anterior cambió: %+v", anterior)
	}
}
