# Vigilancia continua y triage

`skad watch` corre el escáner en segundo plano. Hace un ciclo al arrancar y luego
uno cada `WATCH_INTERVAL` (default `1h`). Para monitoreo en línea del panel se
recomienda `WATCH_INTERVAL=60s` o `30s` en la unit del servicio; cada ciclo
guarda el escaneo en SQLite, compara con el anterior, avisa al SIEM y, si hay
servidor configurado, empuja el escaneo al panel. `--once` ejecuta un solo ciclo
y sale.

```bash
skad watch --once --fixtures --webhook http://127.0.0.1:9000/hook

# Servicio continuo con syslog hacia Wazuh
skad watch --syslog udp://wazuh.local:514
```

En desarrollo usá `./scripts/run watch ...` con los mismos flags.

## Reglas de aviso

- Solo se alerta lo **nuevo o cambiado** que cae en "Actuar ahora". El primer
  escaneo no alerta (`sin escaneo anterior`) y lo de "Revisar después" queda
  para el resumen.
- Cada evento se guarda en la outbox `alert_outbox` por canal con la clave
  `alerta:<hallazgo>:<scan_id>`; la unicidad `(clave, canal)` evita duplicados
  entre corridas y reinicios. Un envío fallido queda pendiente y se reintenta
  en el ciclo siguiente (hasta `WATCH_MAX_DELIVERIES`).
- El resumen diario sale una vez por fecha local a partir de
  `WATCH_SUMMARY_HOUR`, aunque no haya hallazgos. Incluye conteos de actuar,
  revisar y silenciados.
- Si el escaneo no se pudo guardar, el ciclo no encola nada: nunca se avisa
  sobre un estado que no quedó persistido.
- Al recibir SIGTERM/SIGINT deja de programar, espera el ciclo en curso hasta
  `WATCH_SHUTDOWN_TIMEOUT` y sale limpio.
- Si `SKAD_SERVER_URL` está configurada, cada ciclo guardado envía el escaneo a
  `POST /api/scans` después de encolar y entregar la outbox local. El push es
  best-effort: usa timeout de 10 s, un fallo queda como warning en el log
  (`PushErr`) y no cambia el resultado del ciclo ni la outbox; el siguiente
  ciclo reintenta con un escaneo nuevo. Con URL configurada el host explícito
  (`--host` o `SKAD_HOST`) es obligatorio y se usa también en el inventario y
  en los eventos del ciclo. Sin URL no se hace push y el host cae al hostname
  como antes.

## Contrato del evento

Los eventos usan el contrato `scanner.event/v1`:

```json
{
  "schema": "scanner.event/v1",
  "id": "alerta:cve:apache2:CVE-2026-0001:42",
  "tipo": "alerta",
  "ocurrido_en": "2026-12-06T12:00:00Z",
  "host": "vm-scan-01",
  "triage": "nuevo",
  "sources": [{"name": "osv", "updated_at": "2026-12-06T08:00:00Z"}],
  "hallazgo": {
    "key": "cve:apache2:CVE-2026-0001",
    "kind": "cve",
    "service": "apache2",
    "port": "80 (todas)",
    "cve_id": "CVE-2026-0001",
    "severity": "ALTA",
    "exposed": true,
    "kev": true,
    "epss": 0.91,
    "fixed_version": "2.4.66-1",
    "evidence": "escucha en 0.0.0.0:80",
    "source": "osv"
  }
}
```

## Canales

- **Webhook**: `POST` con `Content-Type: application/json`, timeout de 10 s y
  `Authorization: Bearer` si hay token; solo un 2xx cuenta como entregado.
- **Syslog**: RFC 5424 sobre `udp://` o `tcp://`, aplicación `scanner`, msgid
  `CVE_ACTUAR` o `RESUMEN` y el JSON como mensaje.

La integración con el manager está en [wazuh.md](wazuh.md) y el ejemplo de
servicio en
[`deploy/systemd/skad-watch.service`](../deploy/systemd/skad-watch.service).

## Triage

`skad triage` lista y cambia el estado de un hallazgo. Los estados son `nuevo`,
`en_revision`, `mitigado` y `riesgo_aceptado`; se aceptan mayúsculas, espacios y
guiones bajos.

```bash
skad triage
skad triage --set telnet-23 --state riesgo_aceptado --note "red interna"
skad triage --json
```

`nuevo` alerta de inmediato y aparece en el resumen; `en_revision` solo aparece
en el resumen; `mitigado` y `riesgo_aceptado` no generan avisos y se cuentan
como silenciados. El detalle de la TUI muestra el estado y la nota.

El estado vive en SQLite local y sigue siendo la fuente de verdad. Cuando hay
`SKAD_SERVER_URL`, `inventory --push` y cada ciclo de `watch` envían en el
payload v3 un snapshot completo de `triage` con `key`, `state`, `note` y
`updated_at`; el servidor lo refleja por host para que el panel lo muestre en
modo solo lectura, sin devolver cambios al agente. Si el snapshot viaja vacío,
el servidor borra las filas de ese host; si el campo se omite, las conserva. Al
reemplazar el snapshot, el servidor registra en `triage_history` las altas y los
cambios de estado o nota dentro de la misma transacción; los snapshots idénticos
no duplican historia.
