package audit

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func testTime(t *testing.T) time.Time {
	t.Helper()
	return time.Date(2026, 12, 29, 11, 0, 0, 0, time.UTC)
}

func TestReglaA820(t *testing.T) {
	expuesto := Hechos{Puertos: &ChequeoPuertos{
		ObservacionHash: "hash-puertos", Completa: true,
		Exposiciones: []ExposicionRed{{
			Clave: "exposure:all-interfaces:ollama", Servicio: "ollama",
			Tipo: "all-interfaces", Ambito: "todas",
		}},
	}}
	evals := Evaluar(7, "host-1", testTime(t), expuesto)
	ev := buscarEvaluacion(t, evals, "A.8.20")
	if ev.Estado != EstadoNoCumple {
		t.Fatalf("estado = %q, quiero no cumple", ev.Estado)
	}
	if ev.Cobertura != CoberturaParcial {
		t.Fatalf("cobertura = %q, quiero parcial", ev.Cobertura)
	}
	if !contieneTexto(ev.DatosFaltantes, "firewall") {
		t.Fatalf("datos faltantes sin firewall: %+v", ev.DatosFaltantes)
	}
	if !reflect.DeepEqual(ev.EvidenciaHashes, []string{"hash-puertos"}) {
		t.Fatalf("hashes = %+v", ev.EvidenciaHashes)
	}
	if !strings.Contains(ev.Titulo, "ollama") {
		t.Fatalf("título = %q", ev.Titulo)
	}

	sinExposicion := Hechos{Puertos: &ChequeoPuertos{ObservacionHash: "hash-puertos", Completa: true}}
	ev = buscarEvaluacion(t, Evaluar(7, "host-1", testTime(t), sinExposicion), "A.8.20")
	if ev.Estado != EstadoCumple || ev.Cobertura != CoberturaParcial {
		t.Fatalf("sin exposición = %+v", ev)
	}
	if !contieneTexto(ev.DatosFaltantes, "firewall") || !contieneTexto(ev.DatosFaltantes, "NAT") {
		t.Fatalf("sin exposición debe declarar firewall y NAT fuera: %+v", ev.DatosFaltantes)
	}

	sinPuertos := Hechos{}
	ev = buscarEvaluacion(t, Evaluar(7, "host-1", testTime(t), sinPuertos), "A.8.20")
	if ev.Estado != EstadoSinDatos {
		t.Fatalf("sin puertos = %+v", ev)
	}
}

func TestReglaA85(t *testing.T) {
	conInactivo := Hechos{SSH: &ChequeoSSH{
		ObservacionHash: "hash-keys", AccesoHash: "hash-acceso",
		Revisado: true, Fuente: "lastlog",
		Usuarios: []UsuarioSSHInactivo{{
			Clave: "exposure:ssh-unused:bob", Usuario: "bob",
			Ruta: "/home/bob/.ssh/authorized_keys", Fecha: "2020-01-01",
			Fuente: "lastlog",
		}},
	}}
	ev := buscarEvaluacion(t, Evaluar(7, "host-1", testTime(t), conInactivo), "A.8.5")
	if ev.Estado != EstadoNoCumple {
		t.Fatalf("estado = %q, quiero no cumple", ev.Estado)
	}
	if !strings.Contains(ev.Titulo, "bob") || !strings.Contains(ev.Titulo, "2020-01-01") {
		t.Fatalf("título sin usuario o fecha: %q", ev.Titulo)
	}
	if !reflect.DeepEqual(ev.EvidenciaHashes, []string{"hash-keys", "hash-acceso"}) {
		t.Fatalf("hashes = %+v", ev.EvidenciaHashes)
	}

	sinFuente := Hechos{SSH: &ChequeoSSH{
		ObservacionHash: "hash-keys", Revisado: false,
		FuenteFaltante: "lastlog", PermisoFaltante: "permiso denegado",
	}}
	ev = buscarEvaluacion(t, Evaluar(7, "host-1", testTime(t), sinFuente), "A.8.5")
	if ev.Estado != EstadoSinDatos {
		t.Fatalf("sin fuente = %+v", ev)
	}
	if !contieneTexto(ev.DatosFaltantes, "lastlog") || !contieneTexto(ev.DatosFaltantes, "permiso denegado") {
		t.Fatalf("datos faltantes = %+v", ev.DatosFaltantes)
	}
	for _, eval := range Evaluar(7, "host-1", testTime(t), sinFuente) {
		if eval.Estado == EstadoNoCumple {
			t.Fatalf("sin fuente no debe reportar usuario inactivo: %+v", eval)
		}
	}
}

func TestReglaA88(t *testing.T) {
	afectada := Hechos{CVEs: []HechoCVE{{
		Clave: "cve:CVE-2026-0001:apache2", CVEID: "CVE-2026-0001", Producto: "apache2",
		VersionInstalada: "2.4.68", VersionCorregida: "2.4.69", Estado: "afecta",
		Fuente: "osv", ObservacionHash: "hash-cve",
	}}}
	ev := buscarEvaluacion(t, Evaluar(7, "host-1", testTime(t), afectada), "A.8.8")
	if ev.Estado != EstadoNoCumple {
		t.Fatalf("afectada = %+v", ev)
	}
	if !strings.Contains(ev.Titulo, "apache2") || !strings.Contains(ev.Titulo, "2.4.68") ||
		!strings.Contains(ev.Titulo, "2.4.69") || !strings.Contains(ev.Titulo, "osv") {
		t.Fatalf("título = %q", ev.Titulo)
	}
	if !reflect.DeepEqual(ev.EvidenciaHashes, []string{"hash-cve"}) {
		t.Fatalf("hashes = %+v", ev.EvidenciaHashes)
	}

	cubierta := Hechos{CVEs: []HechoCVE{{
		Clave: "cve:CVE-2026-0001:apache2", CVEID: "CVE-2026-0001", Producto: "apache2",
		VersionInstalada: "2.4.71", VersionCorregida: "2.4.69", Estado: "afecta",
		Fuente: "osv", ObservacionHash: "hash-cve",
	}}}
	ev = buscarEvaluacion(t, Evaluar(7, "host-1", testTime(t), cubierta), "A.8.8")
	if ev.Estado != EstadoCumple {
		t.Fatalf("cubierta = %+v", ev)
	}
	if strings.Contains(strings.ToLower(ev.Titulo), "actualizar") {
		t.Fatalf("cubierta no debe proponer actualizar: %q", ev.Titulo)
	}

	noAfecta := Hechos{CVEs: []HechoCVE{{
		Clave: "cve:CVE-2026-0001:apache2", CVEID: "CVE-2026-0001", Producto: "apache2",
		VersionInstalada: "2.4.68", VersionCorregida: "2.4.69", Estado: "no afecta",
		Fuente: "osv", ObservacionHash: "hash-cve",
	}}}
	ev = buscarEvaluacion(t, Evaluar(7, "host-1", testTime(t), noAfecta), "A.8.8")
	if ev.Estado != EstadoCumple {
		t.Fatalf("no afecta = %+v", ev)
	}

	sinVersion := Hechos{CVEs: []HechoCVE{{
		Clave: "cve:CVE-2026-0001:apache2", CVEID: "CVE-2026-0001", Producto: "apache2",
		VersionCorregida: "2.4.69", Estado: "afecta", Fuente: "osv",
	}}}
	ev = buscarEvaluacion(t, Evaluar(7, "host-1", testTime(t), sinVersion), "A.8.8")
	if ev.Estado != EstadoSinDatos {
		t.Fatalf("sin versión = %+v", ev)
	}

	sinFuente := Hechos{CVEs: []HechoCVE{{
		Clave: "cve:CVE-2026-0001:apache2", CVEID: "CVE-2026-0001", Producto: "apache2",
		VersionInstalada: "2.4.68", VersionCorregida: "2.4.69", Estado: "afecta",
	}}}
	ev = buscarEvaluacion(t, Evaluar(7, "host-1", testTime(t), sinFuente), "A.8.8")
	if ev.Estado != EstadoSinDatos {
		t.Fatalf("sin fuente = %+v", ev)
	}
}

func buscarEvaluacion(t *testing.T, evals []Evaluacion, controlID string) Evaluacion {
	t.Helper()
	for _, ev := range evals {
		if ev.ControlID == controlID {
			return ev
		}
	}
	t.Fatalf("no hay evaluación para %s en %+v", controlID, evals)
	return Evaluacion{}
}

func contieneTexto(lista []string, needle string) bool {
	for _, item := range lista {
		if strings.Contains(strings.ToLower(item), strings.ToLower(needle)) {
			return true
		}
	}
	return false
}
