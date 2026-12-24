package voz

import (
	"strings"
	"testing"
)

func find(afirmaciones []Afirmacion, clave Clave) (Afirmacion, bool) {
	for _, a := range afirmaciones {
		if a.Clave == clave {
			return a, true
		}
	}
	return Afirmacion{}, false
}

func TestInterpretarExpuesto(t *testing.T) {
	cases := []struct {
		name string
		amb  string
		want Estado
	}{
		{"red", "red", Si},
		{"todas", "todas", Si},
		{"loopback", "loopback", No},
		{"sin ambito", "", SinDatos},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Interpretar(Evidencia{
				CVEID: "CVE-2026-0001", FechaEscaneo: "2026-12-24", Escucha: tc.amb,
			})
			a, ok := find(got.Afirmaciones, ClaveExpuesto)
			if !ok {
				t.Fatalf("falta expuesto: %+v", got.Afirmaciones)
			}
			if a.Tipo != HechoLocal || a.Estado != tc.want || a.Fuente.Fecha != "2026-12-24" {
				t.Fatalf("afirmación = %+v", a)
			}
		})
	}
}

func TestInterpretarActualizacion(t *testing.T) {
	got := Interpretar(Evidencia{
		CVEID: "CVE-2026-0001", FechaEscaneo: "2026-12-24", Afecta: true, FixedVersion: "2.4.67-1",
	})
	a, ok := find(got.Afirmaciones, ClaveActualizacion)
	if !ok || a.Tipo != Hecho || a.Estado != Si || a.Valor != "2.4.67-1" || a.Fuente.Fecha != "2026-12-24" {
		t.Fatalf("actualización = %+v", a)
	}

	sin := Interpretar(Evidencia{CVEID: "CVE-2026-0001", FechaEscaneo: "2026-12-24", Afecta: true})
	a, ok = find(sin.Afirmaciones, ClaveActualizacion)
	if !ok || a.Estado != SinDatos {
		t.Fatalf("sin versión corregida = %+v", a)
	}
}

func TestInterpretarOficiales(t *testing.T) {
	got := Interpretar(Evidencia{
		CVEID:        "CVE-2026-0001",
		KEVFuente:    Vigente,
		KEV:          true,
		KEVFechaAlta: "2026-12-20",
		KEVFecha:     "2026-12-23",
		CSIRTFuente:  Vigente,
		CSIRT: &AlertaCSIRT{
			Code: "AVC26-00739", Title: "Alerta", Date: "2026-10-13", URL: "https://csirt.gob.cl/a",
		},
		NVDFuente:         Vigente,
		ProveedorConocido: true,
		Proveedor:         true,
		ProveedorURL:      "https://vendor.example/advisory",
		NVDFecha:          "2026-12-22",
	})
	kev, ok := find(got.Afirmaciones, ClaveKEV)
	if !ok || kev.Tipo != Oficial || kev.Estado != Si || kev.Valor != "2026-12-20" || kev.Fuente.Fecha != "2026-12-23" {
		t.Fatalf("kev = %+v", kev)
	}
	csirt, ok := find(got.Afirmaciones, ClaveAlertaCSIRT)
	if !ok || csirt.Tipo != Oficial || csirt.Estado != Si {
		t.Fatalf("csirt = %+v", csirt)
	}
	for _, needle := range []string{"AVC26-00739", "Alerta", "2026-10-13", "https://csirt.gob.cl/a"} {
		if !strings.Contains(csirt.Valor, needle) {
			t.Fatalf("csirt.Valor = %q, falta %q", csirt.Valor, needle)
		}
	}
	if strings.Contains(csirt.Valor, "explotación confirmada") {
		t.Fatalf("CSIRT no debe afirmar explotación: %q", csirt.Valor)
	}
	ref, ok := find(got.Afirmaciones, ClaveReferenciaProveedor)
	if !ok || ref.Tipo != Oficial || ref.Estado != Si || ref.Valor != "https://vendor.example/advisory" {
		t.Fatalf("referencia = %+v", ref)
	}

	fuera := Interpretar(Evidencia{
		CVEID:             "CVE-2026-0001",
		KEVFuente:         Vigente,
		CSIRTFuente:       Vigente,
		NVDFuente:         Vigente,
		ProveedorConocido: true,
	})
	for _, clave := range []Clave{ClaveKEV, ClaveAlertaCSIRT, ClaveReferenciaProveedor} {
		a, ok := find(fuera.Afirmaciones, clave)
		if !ok || a.Estado != No {
			t.Fatalf("%s fuera = %+v", clave, a)
		}
	}
}

func TestInterpretarEPSS(t *testing.T) {
	score := 0.42
	got := Interpretar(Evidencia{
		CVEID: "CVE-2026-0001", EPSSFuente: Vigente, EPSS: &score, EPSSFecha: "2026-12-23",
	})
	a, ok := find(got.Afirmaciones, ClaveEPSS)
	if !ok || a.Tipo != Senal || a.Estado != Si || a.Valor == "" || a.Fuente.Fecha != "2026-12-23" {
		t.Fatalf("epss = %+v", a)
	}

	sin := Interpretar(Evidencia{CVEID: "CVE-2026-0001", EPSSFuente: Vigente})
	a, ok = find(sin.Afirmaciones, ClaveEPSS)
	if !ok || a.Estado != SinDatos {
		t.Fatalf("epss sin puntaje = %+v", a)
	}
}

func TestInterpretarHN(t *testing.T) {
	got := Interpretar(Evidencia{
		CVEID: "CVE-2026-0001", HNFuente: Vigente, HNMenciones: 2, HNFecha: "2026-12-02",
	})
	a, ok := find(got.Afirmaciones, ClaveMencionHN)
	if !ok || a.Tipo != Comunidad || a.Estado != Si || a.Fuente.Nombre != "hacker_news" || a.Fuente.Fecha != "2026-12-02" {
		t.Fatalf("hn = %+v", a)
	}

	sin := Interpretar(Evidencia{CVEID: "CVE-2026-0001", HNFuente: Vigente, HNMenciones: 0})
	a, ok = find(sin.Afirmaciones, ClaveMencionHN)
	if !ok || a.Estado != No {
		t.Fatalf("hn sin menciones = %+v", a)
	}
	if strings.Contains(a.Valor, "seguro") || strings.Contains(a.Valor, "riesgo") {
		t.Fatalf("sin menciones no debe implicar seguridad: %+v", a)
	}
}

func TestInterpretarEstados(t *testing.T) {
	score := 0.25
	got := Interpretar(Evidencia{
		CVEID:       "CVE-2026-0001",
		KEVFuente:   Caida,
		CSIRTFuente: Respaldo,
		CSIRT:       &AlertaCSIRT{Code: "AVC26-1", Date: "2026-10-13"},
		EPSSFuente:  Respaldo,
		EPSS:        &score,
	})
	kev, _ := find(got.Afirmaciones, ClaveKEV)
	if kev.Estado != SinDatos || kev.Fuente.Nombre == "" {
		t.Fatalf("kev caído = %+v", kev)
	}
	csirt, _ := find(got.Afirmaciones, ClaveAlertaCSIRT)
	if csirt.Estado != DatoAntiguo || csirt.Fuente.Fecha != "2026-10-13" {
		t.Fatalf("csirt respaldo = %+v", csirt)
	}
	epss, _ := find(got.Afirmaciones, ClaveEPSS)
	if epss.Estado != DatoAntiguo {
		t.Fatalf("epss respaldo = %+v", epss)
	}

	sin := Interpretar(Evidencia{CVEID: "CVE-2026-0001", EPSSFuente: Respaldo})
	epss, _ = find(sin.Afirmaciones, ClaveEPSS)
	if epss.Estado != SinDatos {
		t.Fatalf("epss respaldo sin puntaje = %+v, quiero sin_datos", epss)
	}
}

func TestInterpretarInvariantes(t *testing.T) {
	got := Interpretar(Evidencia{
		CVEID: "CVE-2026-0001", Afecta: true, FixedVersion: "",
		KEVFuente: Vigente, KEV: false,
		EPSSFuente:  Vigente,
		CSIRTFuente: Vigente, CSIRT: &AlertaCSIRT{Code: "AVC26-1", Title: "Aviso oficial", Date: "2026-10-13"},
		HNFuente: Vigente, HNMenciones: 0,
		NVDFuente: Vigente, ProveedorConocido: true,
		// El estado no se prueba con cadenas.
		TextoAdvertencia: "caché desactualizada del 2026-12-05",
	})
	act, _ := find(got.Afirmaciones, ClaveActualizacion)
	if act.Estado != SinDatos {
		t.Fatalf("FixedVersion vacía = %+v, quiero sin_datos", act)
	}
	epss, _ := find(got.Afirmaciones, ClaveEPSS)
	if epss.Estado != SinDatos {
		t.Fatalf("EPSS ausente = %+v, quiero sin_datos", epss)
	}
	csirt, _ := find(got.Afirmaciones, ClaveAlertaCSIRT)
	if csirt.Tipo != Oficial || csirt.Estado != Si {
		t.Fatalf("CSIRT = %+v", csirt)
	}
	if strings.Contains(csirt.Valor, "explotación") {
		t.Fatalf("CSIRT afirma explotación: %+v", csirt)
	}
	hn, _ := find(got.Afirmaciones, ClaveMencionHN)
	if hn.Estado != No {
		t.Fatalf("HN sin menciones = %+v", hn)
	}
	if strings.Contains(hn.Valor, "seguro") || strings.Contains(hn.Valor, "riesgo") {
		t.Fatalf("HN sin menciones sugiere seguridad: %+v", hn)
	}
	kev, _ := find(got.Afirmaciones, ClaveKEV)
	if kev.Estado != No || kev.Fuente.Fecha == "2026-12-05" {
		t.Fatalf("estado salió del texto de advertencia: %+v", kev)
	}
}

func TestInterpretarOrden(t *testing.T) {
	score := 0.1
	got := Interpretar(Evidencia{
		CVEID: "CVE-2026-0001", FechaEscaneo: "2026-12-24", Escucha: "red", Afecta: true, FixedVersion: "1.2.3",
		KEVFuente: Vigente, KEV: true,
		CSIRTFuente: Vigente,
		NVDFuente:   Vigente, ProveedorConocido: true,
		EPSSFuente: Vigente, EPSS: &score,
		HNFuente: Vigente, HNMenciones: 1,
	})
	want := []Clave{
		ClaveExpuesto, ClaveActualizacion, ClaveKEV, ClaveAlertaCSIRT,
		ClaveReferenciaProveedor, ClaveEPSS, ClaveMencionHN,
	}
	if len(got.Afirmaciones) != len(want) {
		t.Fatalf("afirmaciones = %d, quiero %d: %+v", len(got.Afirmaciones), len(want), got.Afirmaciones)
	}
	for i, clave := range want {
		if got.Afirmaciones[i].Clave != clave {
			t.Fatalf("posición %d = %s, quiero %s", i, got.Afirmaciones[i].Clave, clave)
		}
	}
}

func TestInterpretarOmitirCargandoYClaves(t *testing.T) {
	got := Interpretar(Evidencia{
		CVEID: "CVE-2026-0001", HNFuente: Cargando, NVDFuente: Cargando,
		Claves: []Clave{ClaveExpuesto, ClaveEPSS},
	})
	if len(got.Afirmaciones) != 2 {
		t.Fatalf("afirmaciones = %+v", got.Afirmaciones)
	}
	for _, a := range got.Afirmaciones {
		if a.Clave != ClaveExpuesto && a.Clave != ClaveEPSS {
			t.Fatalf("clave no pedida: %+v", a)
		}
	}
}
