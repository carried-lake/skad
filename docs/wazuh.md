# Integración con Wazuh

El escáner entrega eventos al SIEM por **webhook HTTP** o por **syslog RFC 5424**.
No hay listener entrante: el binario solo escribe hacia la dirección configurada.
La outbox en SQLite guarda pendientes y evita duplicados entre corridas.

## Reglas del escáner

- Solo "Actuar ahora" genera alerta inmediata, y solo cuando el hallazgo es
  nuevo o cambió respecto del escaneo anterior.
- El primer escaneo no alerta.
- El resumen diario llega una vez por fecha local a partir de
  `WATCH_SUMMARY_HOUR` (default `8`) y también cuando no hay hallazgos.
- `mitigado` y `riesgo_aceptado` no generan avisos; `en_revision` solo aparece
  en el resumen.

## Opción A: syslog (recomendada con el manager)

El manager de Wazuh escucha syslog remoto. En el escáner:

```bash
skad watch --syslog udp://wazuh.local:514
# o, si preferís entrega confiable en la misma red:
skad watch --syslog tcp://wazuh.local:514
```

Cada mensaje es:

```
<14>1 2026-12-06T12:00:00Z vm-scan-01 scanner - CVE_ACTUAR - {"schema":"scanner.event/v1",...}
```

- Prioridad `14`: facility `user`, severidad `info`.
- `app-name`: `scanner`.
- `msgid`: `CVE_ACTUAR` para alertas, `RESUMEN` para el resumen.
- `MSG`: el JSON completo del evento.

UDP puede perder datagramas; para Wazuh en otra red se recomienda TCP. La
entrega UDP se marca como exitosa al escribir, sin ack del receptor.

## Opción B: webhook

El webhook hace `POST` con `Content-Type: application/json`, timeout de 10 s y
`Authorization: Bearer <WATCH_WEBHOOK_TOKEN>` si el token está definido. Solo
un `2xx` cuenta como entrega; un `4xx/5xx` deja el evento pendiente y lo
reintenta en el ciclo siguiente.

```bash
skad watch --webhook https://wazuh.local:55000/integration/scanner \
  --webhook-token "$TOKEN"
```

Un webhook típico se implementa con el integrador de Wazuh o con un pequeño
servicio que reciba el JSON y lo escriba como alerta. El escáner no necesita
credenciales de la API de Wazuh.

## Contrato del evento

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

El resumen cambia `tipo` a `resumen` y usa:

```json
{"resumen": {"actuar": 3, "revisar": 9, "silenciados": 2, "total": 14}}
```

Campos útiles para reglas y decoders:

| Campo | Uso |
| --- | --- |
| `tipo` | Separar alertas de resumen. |
| `id` | Deduplicar en el SIEM (`alerta:<clave>:<scan_id>`). |
| `host` | Máquina escaneada. |
| `hallazgo.cve_id` | Agrupar por CVE. |
| `hallazgo.severity` | Nivel del catálogo. |
| `hallazgo.kev` / `hallazgo.epss` | Explotación activa. |
| `hallazgo.fixed_version` | Acción de parche. |
| `sources[].updated_at` | Frescura de OSV, tracker de Arch, MSRC, KEV, EPSS y CSIRT. |

## Ejemplo mínimo de decoder

Wazuh puede decodificar el `MSG` como JSON con un decoder propio. El esqueleto:

```xml
<decoder name="scanner-event">
  <program_name>^scanner$</program_name>
</decoder>

<decoder name="scanner-event-json">
  <parent>scanner-event</parent>
  <plugin_decoder offset="after_parent">JSON_Decoder</plugin_decoder>
</decoder>
```

Después se escribe una regla que use `hallazgo.severity` o `hallazgo.kev`. Las
reglas concretas dependen de la política de cada instalación y no se versionan
en este repo.

## Verificación

```bash
# Un ciclo con fixtures y un receptor local, sin tocar tu historial real
python3 -m http.server 9000 --bind 127.0.0.1 &
skad watch --once --fixtures --webhook http://127.0.0.1:9000/hook \
  --db /tmp/skad-watch-verif.db --log /tmp/watch.log

# La outbox muestra qué se entregó y qué quedó pendiente
sqlite3 /tmp/skad-watch-verif.db \
  'select clave, canal, entregado_en, intentos from alert_outbox'
```

En una instalación migrada la base activa puede seguir en
`~/.local/share/api-noticias-y-cves/scans.db` hasta que muevas el archivo; usá
esa ruta si la nueva todavía no existe.

Si el receptor no responde, el evento queda con `entregado_en = NULL` y el
ciclo siguiente lo reintenta. Un evento ya entregado no se vuelve a enviar.
