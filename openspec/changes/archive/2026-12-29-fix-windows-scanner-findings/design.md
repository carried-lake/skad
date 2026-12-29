# Design

## Context

Ver `proposal.md` y la evidencia de aceptación
`docs/done/2026-12-24-c10-vm-windows.md`. El código actual ya tiene dominio
separado (`discovery`, `exposure`, `msrc`, `inventory`, `tui`) y pruebas por
capa. Cada defecto se corrige en la capa que posee la regla:

- `internal/discovery`: nombre de host Windows, modelo `WindowsData` y ámbito de
  listeners.
- `internal/msrc`: consulta HTTP a MSRC y derivación de línea de producto.
- `internal/exposure`: lectura y parseo del registro de seguridad 4624.
- `internal/inventory`: contrato JSON de `inventory --output`.
- `internal/tui`: presentación del banner de warnings.

## Goals / Non-Goals

**Goals:**

- Corregir los cinco defectos de producto que bloquean los criterios 2.2, 2.3,
  3.1, 3.2, 5.1 y 5.2 de la aceptación C10.
- Mantener compatibilidad de `contract_version=2` y del push v3.
- Cubrir cada escenario BDD con tests unitarios ejecutables en Linux/CI.

**Non-Goals:**

- Repetir la corrida manual en la VM Windows.
- Exponer PID o software en la TUI más allá de los warnings.
- Cambiar el contrato de `POST /api/scans` o migraciones.

## Decisions

1. **MSRC sin `$select`.**
   - `HTTPDownloader.Vulnerabilities` deja de enviar `$select`; el endpoint
     queda sin query en la primera página. `$filter` de `AffectedProducts` se
     conserva.
   - Evidencia empírica (2026-12-29): la URL con `$select` devuelve 403 HTML
     (`Service unavailable`); sin `$select` devuelve 200 JSON con paginación.
   - Alternativa descartada: reintentar con otro `$select` o degradar a CVRF;
     el payload completo ya se decodifica con los structs actuales y cabe en
     `maxBodyBytes`.
   - Test rojo: servidor `httptest` que responde 403 si `$select` está presente
     y 200 si no.

2. **Nombre Windows 11 derivado del build en el dominio de descubrimiento.**
   - Función pura `normalizeWindowsHost` en `internal/discovery`: si
     `ProductName` contiene `Windows 10` y el build numérico es `>= 22000`,
     reemplaza el prefijo por `Windows 11`.
   - Se aplica al entrar el modelo crudo (`collectWindows` y
     `LoadWindowsFixture`) y defensivamente en `DiscoverWindowsWith`; así
     `os_name`, la unidad del host y la línea MSRC usan el mismo valor.
   - Alternativa descartada: corregir solo en `msrc.ProductLine`; habría dejado
     `os_name` y la TUI mostrando Windows 10.
   - Invariante: un host con build `>= 22000` nunca se presenta como Windows 10.

3. **Registro 4624 en XML.**
   - `WindowsAccess` invoca `wevtutil qe Security ... /f:xml` y parsea con
     `encoding/xml`: `System/TimeCreated/@SystemTime` y
     `EventData/Data[@Name=TargetUserName]`.
   - Alternativa descartada: `/f:text` depende del idioma; PowerShell agrega una
     dependencia de ejecución no usada por el resto del colector.
   - Cualquier error de comando o parseo produce un `Aviso` de revisión SSH
     incompleta, sin usuarios inventados.

4. **Bloque `windows` aditivo en `inventory --json`.**
   - `inventory.Output` agrega `windows,omitempty` con:
     `host` (`HostInfo`), `services` (`WindowsService` con `pid`), `software`
     (`WindowsSoftware`) y `listeners` (`port`, `address`, `scope`, `pid`).
   - El ámbito se calcula con la misma regla que `windowsListening`; se expone
     un tipo de reporte en `discovery` para no duplicar reglas.
   - `Bundle` conserva `*discovery.WindowsReport`, derivado de `WindowsData`
     cuando existe; `scanpush` sigue armando su payload con campos explícitos,
     por lo que v3 no cambia.
   - Alternativa descartada: meter servicios sin mapear en `services`; alteraría
     totales, prioridad y el contrato existente. `contract_version` permanece 2
     porque el campo es aditivo y opcional.

5. **Banner multilínea con todos los warnings.**
   - `Model.bannerLines()` devuelve una línea por warning (o error, o fixtures),
     truncada al ancho; `bannerHeight()` usa `len(bannerLines())` y el cuerpo se
     recalcula con la altura existente.
   - Se mantiene el orden de `Warnings`, así MSRC y SSH incompleta quedan
     visibles a la vez.
   - Alternativa descartada: mostrar solo el primer warning o un contador; la
     aceptación exige ver el warning SSH en la cabecera.

## Entidades y límites

- **HostInfo**: producto normalizado, versión de display, build, arquitectura,
  edición. Invariante: coherencia nombre-build.
- **WindowsData**: modelo crudo de servicios, software y listeners; no incluye
  datos curados ni decisiones de prioridad.
- **WindowsReport**: vista de contrato para `inventory --json`; deriva el ámbito
  de cada listener sin mutar el modelo crudo.
- **Aviso**: incompletitud estructurada de un chequeo; el dominio de exposición
  decide el mensaje y el inventario solo lo propaga.

## Risks / Trade-offs

- **Respuesta MSRC más grande al quitar `$select`** → el límite de 64 MiB y la
  paginación actual la soportan; se prueba con servidor de dos páginas.
- **XML de `wevtutil` varía en namespaces** → el parser usa nombres locales y
  atributos; se prueba con el XML real documentado en la evidencia.
- **Bloque `windows` expone rutas y nombres locales** → es JSON local no
  versionado; la evidencia de aceptación se sigue saneando.
- **Muchos warnings reducen el cuerpo de la TUI** → el layout ya tiene altura
  mínima y aviso de terminal pequeña; se agrega prueba de dos warnings.
- **MSRC externo puede seguir fallando por red** → el bloqueo externo se
  documenta y no se convierte en `0` CVEs.

## Migration Plan

Sin migraciones ni cambios de esquema. Rollback: revertir el commit del change;
el contrato `windows` es opcional y desaparece sin romper clientes de v2.
