# Proposal

Tipo: negocio.

## Why

Hoy las noticias de skad son citas literales de otros: titulares y puntos de
Hacker News, referencias de NVD y textos de alertas CSIRT, sin decir qué
significan para el hallazgo. El producto conoce el inventario, la exposición, la
versión corregida, KEV, EPSS y el CSIRT, pero no los traduce a una voz propia; se
lee como una página que junta lo que dicen los demás. El centro del proyecto es
la transparencia y sinceridad, así que solo debe afirmar lo que puede respaldar
y declarar lo que no sabe.

## What Changes

- **Voz determinista por CVE**: interpreta la evidencia existente en las
  afirmaciones `Expuesto en este host`, `Actualización disponible`, `En KEV`,
  `Alerta CSIRT`, `Referencia del proveedor`, `EPSS` y `Mencionado en HN`. Cada
  una declara tipo (hecho local, hecho, oficial, señal o comunidad), fuente,
  fecha y estado (`sí`, `no`, `sin datos` o `dato antiguo`).
- **TUI**: el panel `Noticias` deja de abrir con las secciones de terceros y
  muestra primero la voz propia del CVE seleccionado; las fuentes externas
  quedan como evidencia, con Hacker News al final como señal comunitaria.
  `FixedVersion` vacía es `sin dato`; EPSS ausente con la fuente cargada es
  `sin score`; una referencia del proveedor se evalúa antes del tope de tres
  referencias. `Sin menciones en HN` nunca significa `sin riesgo`, y una alerta
  CSIRT es una alerta oficial, no una confirmación de explotación.
- **Estado de fuente estructurado**: los estados de frescura y respaldo se
  obtienen de datos estructurados por fuente, no de interpretar cadenas de
  advertencia. Se incorpora la fecha del escaneo a las afirmaciones locales.
- **`/api/noticias`**: agrega de forma aditiva la voz determinista de cada
  noticia vinculada a un CVE por identificador en título o URL, usando solo la
  evidencia que el servidor ya tiene: CVE de NVD, último hallazgo ingerido por
  host (expuesto, KEV, EPSS, versión corregida) y la mención comunitaria de HN.
  Los campos, filtros y paginación existentes no cambian.
- **Especificaciones**: se modifica `inventory-tui` (reemplaza el requisito de
  Contexto externo por la voz determinista) y se modifica `api-contract` (bloque
  aditivo de voz en `/api/noticias`).

## Fuera de alcance

- Resúmenes generados por LLM o redacción editorial no determinista.
- Fuentes nuevas o llamadas de red nuevas para componer la voz.
- Cambiar la regla de priorización D6 o el paquete `internal/priority`.
- Ingestar alertas CSIRT o persistir referencias NVD en `cmd/server`; por eso la
  voz del API no emite `Alerta CSIRT` ni `Referencia del proveedor`.
- Cambiar el contrato de `POST /api/noticias` o la identidad `hn_id` del feed.
- Reemplazar Hacker News como fuente o retirar la tabla `noticias_hn`.
- Presupuesto de espacio de la TUI más allá de lo que ya fija `inventory-tui`.

## Capabilities

### New Capabilities

Ninguna.

### Modified Capabilities

- `inventory-tui`: el panel `Noticias` muestra la voz determinista por CVE con
  afirmaciones, tipos, fuentes, fechas y estados explícitos, en lugar de exigir
  dos secciones de terceros.
- `api-contract`: `/api/noticias` expone de forma aditiva la voz determinista
  basada en la evidencia ya presente en el servidor.

## Impact

- **TUI**: `internal/cvecontext` (evidencia y estado de fuente), `internal/tui`
  (modelo, panel y render) y `cmd/tui` (fecha de escaneo si falta en el modelo).
- **Servidor**: `internal/handlers/noticias.go`, `internal/handlers/sync.go` y
  consultas de lectura sobre `cves` y `findings`; contrato JSON de
  `/api/noticias`.
- **Datos**: sin migraciones; se leen columnas y tablas existentes.
- **Dependencias**: ninguna nueva.
- **Riesgo**: la voz puede sobreafirmar si una etiqueta se redacta como
  explotación confirmada. Se mitiga con la tabla de condiciones, los cuatro
  estados y pruebas escenario por afirmación.
