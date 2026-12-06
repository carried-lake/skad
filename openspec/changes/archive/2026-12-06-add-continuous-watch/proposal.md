# Proposal: ejecución continua y envío al SIEM

## Why

C7 cerró el escaneo con priorización y contexto de país, pero el binario solo
trabaja cuando alguien abre la TUI o corre `inventory`. C8 convierte ese
escaneo puntual en vigilancia: ciclos periódicos en segundo plano, aviso
inmediato a Wazuh cuando un hallazgo entra en "Actuar ahora" (sin repetirlo en
cada corrida), resumen diario para el resto y estados de triage para silenciar
lo mitigado o aceptado. Es la última pieza del Track C antes de F4/F5.

## What Changes

- Comando `tui watch` en `cmd/tui`: ciclo inmediato y luego uno por intervalo
  (`WATCH_INTERVAL`, default `1h`), con `--once` para una sola corrida (útil
  para cron/systemd timer y para verificar). Cada ciclo descubre, detecta,
  enriquece, prioriza y guarda el escaneo como ya hace `inventory`.
- Paquete `internal/watch` con la lógica del ciclo: detectar hallazgos nuevos o
  cambiados que están en "Actuar ahora", filtrar por triage, encolar eventos y
  entregar pendientes. El primer escaneo nunca alerta (`sin escaneo anterior`);
  si el escaneo no se pudo guardar, el ciclo tampoco alerta.
- Paquete `internal/alert` con el contrato JSON `scanner.event/v1`, un emisor
  webhook HTTP (POST, token opcional) y un emisor syslog RFC 5424 por
  `udp://`/`tcp://`, más un emisor compuesto por canal.
- Outbox en SQLite: cada evento se encola por canal con una clave estable
  (`alerta:<key>:<scan_id>` o `resumen:<YYYY-MM-DD>`); el envío exitoso se
  marca y el fallido queda pendiente para el siguiente ciclo. La unicidad
  `(clave, canal)` evita duplicados entre corridas y entre reinicios.
- Paquete `internal/triage` con los estados `nuevo`, `en_revision`,
  `mitigado` y `riesgo_aceptado`, normalización de nombres y persistencia en
  SQLite. `nuevo` alerta; `en_revision` solo va al resumen diario; `mitigado` y
  `riesgo_aceptado` silencian y se cuentan aparte.
- Comando `tui triage` para listar y cambiar el estado (`--set`, `--state`,
  `--note`, `--json`), y línea de triage en el detalle de la TUI.
- Resumen diario: el primer ciclo con hora local mayor o igual a
  `WATCH_SUMMARY_HOUR` (default `8`) envía un evento por día con conteos de
  actuar, revisar y silenciados; se envía aunque no haya hallazgos.
- Apagado ordenado con SIGINT/SIGTERM: deja de programar ciclos, espera el
  ciclo en curso hasta `WATCH_SHUTDOWN_TIMEOUT` (default `10s`) y sale 0.
- Validación estricta al arrancar: intervalo y timeout positivos, hora 0–23,
  URL webhook `http(s)`, dirección syslog `udp://` o `tcp://` con puerto, y al
  menos un canal cuando `watch` está activo. Un valor inválido no arranca.
- Documentación: sección de `watch`/triage en `README.md`, ejemplo de unidad
  systemd en `deploy/systemd/` y nota de integración con Wazuh en
  `docs/wazuh.md`.

## Capabilities

### New Capabilities

- `continuous-watch`: ciclos periódicos, detección de lo nuevo en "Actuar
  ahora", primer escaneo sin alertas, resumen diario y apagado ordenado.
- `siem-delivery`: contrato del evento, webhook y syslog, outbox por canal,
  dedupe entre corridas y reintento de lo pendiente.
- `triage`: estados, persistencia, CLI y efecto sobre alertas y resumen.

### Modified Capabilities

- `scan-history`: un ciclo de `watch` guarda su escaneo y no avisa si el
  guardado falló.

## Impact

- Código: `cmd/tui` (comandos `watch` y `triage`), `internal/watch`,
  `internal/alert`, `internal/triage`, `internal/inventory` (exponer
  `ScanID`/`Saved`), `internal/store` y `internal/store/sqlite` (outbox y
  triage), `internal/tui` (estado de triage en el detalle).
- Base de datos: solo SQLite local; dos tablas nuevas creadas con
  `CREATE TABLE IF NOT EXISTS` en `internal/store/sqlite`, sin migración
  destructiva ni cambios en Postgres.
- Contrato: nuevo JSON `scanner.event/v1` hacia Wazuh. `inventory --json` y la
  TUI conservan sus campos actuales; el detalle agrega una línea.
- Dependencias: ninguna nueva (HTTP estándar, `net`, `log/syslog` no se usa
  porque fija formato y no soporta RFC 5424; el datagrama se arma a mano).
- Operación: el binario puede correr como servicio systemd; sigue siendo un
  único ejecutable estático y no requiere Postgres.

## Fuera de alcance

- Auth del panel y deploy (F4), alertas por email o Slack (F5).
- Reglas y decoders del lado de Wazuh: el repo entrega el evento y documenta
  los campos; la configuración del manager queda en `docs/wazuh.md`.
- Multihost, servidor central o escaneo remoto por SSH.
- Edición de triage dentro de la TUI (solo lectura del estado; se cambia por
  CLI).
- Cola con backoff exponencial y prioridades: lo pendiente se reintenta una vez
  por ciclo, en orden de inserción.
- Podar eventos entregados: se conservan como auditoría local (filas chicas).
- Noticias de Hacker News y fuentes fuera de Chile.
