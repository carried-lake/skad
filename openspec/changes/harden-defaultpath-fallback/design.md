# Design

## Context

Ver `proposal.md`. `store.DefaultPath` resuelve `~/.local/share/skad/scans.db`
(o variante Windows) y consulta `~/.local/share/api-noticias-y-cves/scans.db`
solo si la ruta nueva no existe. La decisión se toma con `os.Stat` sin mirar el
tipo de archivo ni el tamaño, y los errores distintos de «no existe» se tratan
como ausencia.

## Goals / Non-Goals

**Goals:**

- Decidir la ruta evaluando existencia, tipo regular y tamaño del historial.
- Mantener la firma pública `DefaultPath() (string, error)` y los paths por SO.
- Hacer la resolución testeable con un `stat` inyectable y errores inyectables.

**Non-Goals:**

- Copiar, fusionar o borrar archivos SQLite.
- Cambiar el esquema, los flags de la TUI o la forma en que se muestran avisos.
- Validar la salud interna de la base (tablas o filas): el tamaño del archivo
  regular es la señal de «poblado».

## Decisions

### D1. Adoptar el heredado en lugar de avisar y mantener el nuevo

Se elige devolver la ruta heredada cuando el historial nuevo falta o está vacío
y el heredado es un archivo regular poblado (o existe como regular cuando el
nuevo falta). Adoptar conserva el triage y el baseline de diff sin tocar el
sistema de avisos ni la firma pública. Alternativas:

- Avisar por stderr y devolver la ruta nueva: exige cambiar la firma o sumar
  un canal de log al contrato puro; además el operador debe actuar a mano.
- Copiar el heredado al nuevo: side effect en una función de resolución,
  duplica datos y complica el rollback.

### D2. Clasificar la ruta con un predicado puro e inyectar `stat`

La resolución se separa en una función interna que recibe SO, entorno, home y
`stat`, y un predicado de dominio:

- **Historial nuevo**: archivo regular con contenido es preferible y termina la
  decisión sin consultar el heredado.
- **Historial heredado candidato**: solo si el nuevo no existe o existe vacío.
  Se adopta solo si es archivo regular; si el nuevo está vacío, además debe
  tener contenido.
- **Error de estadística**: distinto de «no existe» se propaga con la ruta en
  el mensaje; no se convierte en ausencia.

Las invariantes son: un historial nuevo poblado nunca se reemplaza; un heredado
no regular nunca se devuelve; la resolución no escribe en disco; toda ruta
mencionada en un error es la evaluada.

### D3. Mantener `defaultPath` y `legacyPath` puros para Windows

Las funciones de resolución por SO no cambian. Los tests existentes de Windows
y XDG se conservan; los nuevos usan archivos temporales reales y un `stat`
falso solo para simular errores de permisos.

## Risks / Trade-offs

- [Un archivo SQLite válido con tamaño cero se trata como vacío y cede ante un
  heredado poblado] → Un SQLite recién creado sin datos no tiene historial
  útil; el heredado es la mejor fuente.
- [La detección por tamaño no distingue una base con tablas vacías] → Es una
  señal suficiente para el caso reportado y evita abrir SQLite durante la
  resolución.
- [Errores de `stat` en rutas inaccesibles pasan de silenciosos a fatales] →
  El mensaje nombra la ruta y permite corregir permisos; es preferible a
  ocultar el historial heredado.
