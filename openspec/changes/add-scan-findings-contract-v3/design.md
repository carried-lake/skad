# Design

## Context

Ver `proposal.md` para la motivación y `specs/` para el contrato de
comportamiento. El cambio toca tres puntos ya existentes:

- `internal/scanpush/payload.go` arma el payload desde `inventory.Output` y hoy
  envía `contract_version=2` con servicios, fuentes y metadatos de SO. El
  inventario ya expone `Priority.Actuar` y `Priority.Revisar` con
  `priority.Candidate`, que incluye `Key`, `CVEID`, `Service`, `Severity`,
  `FixedVersion`, `Evidence`, `Source` e `InstalledVersion` (este último con
  `json:"-"`).
- `internal/ingest/decode.go` acepta solo `contract_version=2` y
  `internal/ingest/postgres/store.go` persiste `scans.payload` completo en JSONB,
  deriva watchlist por servicios y expone `UltimosEscaneos`, `DetalleMaquina` y
  `FuentesHost`.
- `internal/handlers/panel_machines.go` y
  `internal/handlers/templates/{maquinas,maquina}.html` muestran CVEs por host
  consultando `MatchesPanel` con `PanelFilter.Host`, es decir, matching por
  `vendor`/`product` contra la watchlist. `PanelStore` es la interfaz que
  consumen los handlers y `fakePanelStore` la implementación de tests.

El change activo `add-panel-machines-view` ya agrega las rutas de máquinas y los
campos de SO; las specs main todavía no tienen esas adiciones sincronizadas.
Este change se apoya en esa vista existente y evita tocar la página principal.

## Goals / Non-Goals

**Goals:**

- Extender el contrato de escaneo a v3 de forma aditiva para el servidor:
  aceptar v2 y v3, con `findings` obligatorio en v3.
- Guardar el payload completo y una proyección consultable de hallazgos por host
  en `findings`, reemplazada atómicamente en cada ingesta.
- Mostrar en `/maquinas` y `/maquinas/{host}` los hallazgos v3 tal como los
  reportó el agente, con versión instalada y versión corregida.
- Mantener funcionando los hosts con último escaneo v2 sin migración de datos.

**Non-Goals:**

- No se persiste historial de hallazgos por escaneo en `findings`; el historial
  completo sigue en `scans.payload`.
- No se agregan paginación, filtros ni búsqueda a la tabla de hallazgos v3.
- No se envían hallazgos de exposición, prioridad, KEV/EPSS, remediación ni
  triage; esta iteración cubre solo CVEs visibles que afectan al host.
- No se cambia el matching de la watchlist ni la página principal `/`.

## Decisions

1. **Contrato v3 del push con versionado explícito y v2 coexistente.**
   `ingest.ContractVersion` pasa a ser `3`, pero `inventory.ContractVersion`
   sigue en `2`: `inventory --json` conserva su campo `findings` de exposición y
   su contrato actual para la TUI; el contrato v3 aplica al payload de push que
   arma `scanpush`. `Decode` inspecciona el `contract_version` del JSON y acepta
   `2` o `3`; cualquier otro valor devuelve `ErrVersionDesconocida`. El wire de
   v3 usa `Findings *[]Finding` para distinguir “campo ausente” (error 400) de
   `findings:[]` (válido), mientras `ingest.Payload` expone `Findings []Finding`
   inicializado como lista vacía para que el JSON de salida nunca sea `null`. Un
   v2 puede seguir trayendo campos extra (incluido su bloque de exposición
   `findings`) y se decodifica ignorándolos igual que antes.
   Alternativa descartada: hacer `findings` opcional en v2; dejaría al servidor
   sin forma de distinguir “agente viejo sin hallazgos” de “host v3 sin
   hallazgos”. Alternativa descartada: subir `inventory.ContractVersion` a 3;
   chocaría con el `findings` de exposición de `inventory.Output` y rompería a
   los consumidores del JSON local sin necesidad.

2. **Los hallazgos salen de lo que el agente ya muestra, no de una segunda
   detección.**
   `scanpush.BuildPayload` recorre `Priority.Actuar` y `Priority.Revisar`,
   filtra `Kind == priority.KindCVE` y mapea cada candidato a `ingest.Finding`:
   - `key` ← `Candidate.Key` (`cve:<cve_id>:<producto>`, ya estable en el agente)
   - `cve_id` ← `Candidate.CVEID`
   - `service` ← `Candidate.Service`
   - `version` ← `Candidate.InstalledVersion`
   - `fixed_version` ← `Candidate.FixedVersion` (opcional)
   - `severity` ← `Candidate.Severity`
   - `evidence` ← `Candidate.Evidence`
   - `source` ← `Candidate.Source` (opcional)

   Se deduplican por `key` de forma defensiva y se conserva el orden de
   prioridad del agente. No se usan `bundle.Findings` (exposición) ni
   `Hidden`. Alternativa descartada: recalcular CVEs en el servidor desde el
   inventario; duplicaría la detección nativa, el catálogo y la lógica de
   versiones, y produciría resultados distintos de la TUI.

3. **Validación de hallazgos en `internal/ingest` con error tipado.**
   Se agrega `ErrHallazgoInvalido` y `validarHallazgos`, mapeado a 400 en
   `responderErrorIngesta`. Se recortan espacios y se rechazan valores vacíos
   en los campos obligatorios, caracteres de control y longitudes máximas:
   `key` 200, `cve_id` 128, `service` 200, `version` 200, `fixed_version` 200,
   `severity` 32, `evidence` 500, `source` 100. `service` se normaliza con
   `watchlist.Normalizar`; el resto se conserva recortado. Se rechazan `key`
   duplicadas dentro del payload con 400. Alternativa descartada: dejar que
   Postgres falle por restricciones; el handler devolvería 500 en vez de un 400
   que nombre el campo.

4. **Tabla `findings` como proyección del último escaneo por host.**
   La migración aditiva `000011_scan_findings.up.sql` crea `public.findings`:
   `id` identity, `host` con check de caracteres, `scan_id` FK a `scans(id)` con
   `ON DELETE CASCADE`, `key`, `cve_id`, `service`, `version`, `fixed_version`
   nullable, `severity`, `evidence`, `source` nullable y
   `UNIQUE (host, key)`. El `down` hace `DROP TABLE IF EXISTS`.
   En `IngestScan`, dentro de la misma transacción que inserta el escaneo y
   reemplaza la watchlist, se ejecuta `DELETE FROM findings WHERE host = $1` y,
   si el payload es v3, se insertan las filas nuevas con el `scan_id`. Un
   escaneo v2 también limpia los hallazgos vigentes del host: el último escaneo
   es la verdad y el panel debe caer al fallback de producto en vez de mostrar
   hallazgos viejos. El borrado es físico porque el historial completo queda en
   `scans.payload`; se descarta `deleted_at` aquí para no duplicar retención ni
   cargar una tabla de estado vigente con filas muertas.

5. **Lectura de hallazgos separada del payload JSONB.**
   `ingest/postgres.Store` agrega `HallazgosHost(ctx, host) ([]ingest.Finding,
   error)`, que consulta `findings WHERE host = $1` y devuelve una lista vacía
   si no hay filas (incluido host inexistente). El orden base es determinista
   por `key`; el panel reordena por severidad descendente y luego `cve_id`/
   `service`/`key` usando los helpers de severidad existentes. Se evita leer y
   decodificar `scans.payload` en cada request de panel.
   Alternativa descartada: agregar `Findings` a `ScanDetail`; serviría al
   detalle pero no al listado `/maquinas`, que necesita conteos por host.

6. **El panel decide la fuente según la versión del último escaneo.**
   `PanelStore` incorpora `HallazgosHost`. En `Maquinas`, por cada resumen:
   si `ContractVersion >= 3` se consultan los hallazgos y se arma el texto de
   conteo (`N hallazgos · X críticas · Y altas`); si es v2 se mantiene
   `MatchesPanel` sin cambios. En `Maquina`, la ruta v3 ignora cursor/filtros
   de la tabla antigua, consulta `HallazgosHost` y renderiza una tabla con CVE,
   Servicio, Versión, Versión corregida, Severidad y Evidencia; un host v2 sigue
   el camino actual de `MatchesPanel`. Un v3 con `findings` vacío muestra un
   estado vacío explícito y **no** cae al matching por producto.
   Alternativa descartada: unificar ambas tablas en el template; las columnas y
   la semántica de conteo son distintas y el fallback v2 debe seguir intacto.

7. **Sin cambios en la derivación de watchlist.**
   Los escaneos v3 siguen enviando `services` y `IngestScan` sigue derivando
   las entradas `scan` de watchlist. Eso preserve el panel principal `/` y el
   matching manual existente; la vista de máquinas simplemente deja de usar ese
   matching para hosts v3. Retirar la derivación queda fuera de este change.

## Risks / Trade-offs

- **Solo viajan CVEs visibles bajo el nivel del agente** → el panel muestra lo
  mismo que el agente en ese escaneo; si se corre con `--min-severity` alto, las
  CVEs ocultas no llegan. Mitigación: documentar que el nivel del agente define
  el alcance enviado; un change posterior puede enviar todos los afectados.
- **Un candidato sin `InstalledVersion` produciría un hallazgo inválido** → el
  servidor exige `version` no vacía y respondería 400. Mitigación: los tests de
  `scanpush` cubren el mapeo desde `Output`; si aparece un producto sin versión
  en el inventario real, se detecta en el push y se corrige el mapping o el
  criterio de envío, sin inventar una versión en el servidor.
- **La tabla `findings` no guarda historial** → perdería trazabilidad si se
  consultara sola; el historial sigue en `scans.payload` y este change no borra
  escaneos. Mitigación: mantener la responsabilidad de retención en `scans`.
- **Reemplazo físico y escrituras concurrentes** → dos ingestas del mismo host
  podrían pisarse. Mitigación: se conserva el advisory lock por host y la
  transacción única que ya usa `IngestScan`.
- **Sin paginación de hallazgos v3** → un host con cientos de hallazgos renderiza
  la tabla completa. Mitigación: la tabla representa solo el último escaneo; se
  deja paginación/filtros para un change posterior si el volumen lo exige.
- **Cruce con el change activo `add-panel-machines-view`** → ambos tocan
  `scan-push`, `scan-ingestion` y `local-panel`. Mitigación: al archivar,
  sincronizar primero el change de vista de máquinas y luego este; verificar
  `openspec validate` y las specs resultantes.

## Migration Plan

1. Aplicar la migración `000011_scan_findings` (aditiva, idempotente) en
   Postgres.
2. Desplegar primero el servidor: acepta v2 y v3, y mantiene la vista v2 para
   los agentes existentes.
3. Desplegar después los agentes con `scanpush` v3. En el primer push v3 de un
   host, `findings` reemplaza los hallazgos vigentes y `/maquinas/{host}` cambia
   de matching por producto a la tabla de hallazgos.
4. Rollback: volver los agentes a v2 hace que el servidor limpie los hallazgos
   del host y el panel regrese al matching por producto. Si se revierte también
   el servidor, aplicar el `down` de `000011`.
