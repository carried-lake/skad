---
name: cambio-negocio
description: Flujo SDD, DDD, BDD y TDD para cambios de negocio o complejos en skad. Usar al planificar o implementar reglas de negocio, dominio, contratos, persistencia, auth o cambios que crucen varios paquetes.
---

# Cambio de negocio

## Cuándo usar

- Negocio: reglas, dominio, contratos o persistencia.
- Negocio: auth, seguridad, estados o varios paquetes.
- Negocio: supera aproximadamente diez archivos.
- Técnico: CI, build, docs, estilos o refactor.
- En duda, tratar como negocio.

## Flujo obligatorio

1. Specify: crear `proposal.md` y `spec.md`.
2. Specify: escribir reglas y criterios aceptación.
3. Specify: escenarios BDD con WHEN y THEN.
4. Design: documentar arquitectura y componentes afectados.
5. Design: comparar alternativas y decisiones.
6. Design: modelar dominio con lenguaje ubicuo.
7. Plan: dividir en tareas pequeñas y verificables.
8. Plan: asignar test y comando a cada tarea.
9. Implement: escribir test rojo por escenario.
10. Implement: código mínimo hasta verde.
11. Implement: refactorizar con tests verdes.
12. Verify: ejecutar suites y revisar diff.
13. Verify: comprobar criterios y desviaciones.
14. Archive: sincronizar y archivar con OpenSpec.

## Reglas

- Dominio sin detalles de HTTP o SQL.
- Español es lenguaje ubicuo.
- Cada escenario BDD tiene test.
- No marcar tarea sin evidencia.
- Toda tarea registra test y comando.
- Un change OpenSpec equivale a un MR.
- Cambios técnicos acotados van directos.
- Ejemplos de código sin comentarios.

## Ejemplos sin comentarios

```go
package triage

type Estado string

const (
	Nuevo          Estado = "nuevo"
	Mitigado       Estado = "mitigado"
	RiesgoAceptado Estado = "riesgo_aceptado"
)

type Hallazgo struct {
	Clave  string
	Estado Estado
}

func (h Hallazgo) Activo() bool {
	return h.Estado != Mitigado && h.Estado != RiesgoAceptado
}
```

```go
func TestHallazgoMitigadoNoAlerta(t *testing.T) {
	h := Hallazgo{Clave: "cve-2026-1", Estado: Mitigado}
	if h.Activo() {
		t.Fatalf("mitigado no debe estar activo")
	}
}
```
