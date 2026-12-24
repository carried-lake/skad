# runtime-config Specification

## Purpose
Validar al arranque los valores de configuración que el servidor asume
correctos, para fallar con un mensaje accionable en vez de degradar en silencio.

## Requirements

### Requirement: Validación estricta de HN_MAX_ITEMS

`HN_MAX_ITEMS` SHALL ser mayor que 0 cuando se carga la configuración del
servidor; un valor cero o negativo SHALL impedir el arranque con un error que
nombre la variable.

#### Scenario: Límite en cero

- **WHEN** se arranca el servidor con `HN_MAX_ITEMS=0`
- **THEN** `Load` devuelve un error que menciona `HN_MAX_ITEMS`
- **AND** el servidor no arranca

#### Scenario: Límite negativo

- **WHEN** se arranca el servidor con `HN_MAX_ITEMS=-1`
- **THEN** `Load` devuelve un error que menciona `HN_MAX_ITEMS`

#### Scenario: Límite válido

- **WHEN** se arranca el servidor con `HN_MAX_ITEMS=50`
- **THEN** la configuración carga sin error

### Requirement: Validación de la configuración del panel

Cuando el panel está activo, `API_KEY` SHALL ser no vacía y `PANEL_SINCE`, si
está definida, SHALL ser una fecha válida. `TZ` SHALL corresponder a una zona
horaria cargable y `PANEL_COOKIE_SECURE` SHALL ser un booleano estricto (default
`false`). `SERVER_BIND` SHALL poder ser público porque el panel exige login. Un
valor inválido SHALL impedir el arranque con un mensaje que nombre la variable.

#### Scenario: Panel activo sin credencial

- **WHEN** `PANEL_ENABLED=true` y `API_KEY` está vacía
- **THEN** `Load` devuelve un error que menciona `API_KEY` y `PANEL_ENABLED`
- **AND** el servidor no arranca

#### Scenario: Panel con bind público

- **WHEN** `PANEL_ENABLED=true`, `API_KEY` no está vacía y
  `SERVER_BIND=0.0.0.0`
- **THEN** `Load` no devuelve error
- **AND** el panel sigue exigiendo login en cada request

#### Scenario: `PANEL_COOKIE_SECURE` inválido

- **WHEN** `PANEL_COOKIE_SECURE=casi`
- **THEN** `Load` devuelve un error que menciona `PANEL_COOKIE_SECURE`
- **AND** el servidor no arranca

#### Scenario: `PANEL_SINCE` inválido

- **WHEN** `PANEL_SINCE=ayer`
- **THEN** `Load` devuelve un error que menciona `PANEL_SINCE`
- **AND** el servidor no arranca

#### Scenario: `TZ` inválido

- **WHEN** `TZ=America/NoExiste`
- **THEN** `Load` devuelve un error que menciona `TZ`
- **AND** el servidor no arranca

#### Scenario: Configuración válida

- **WHEN** `PANEL_ENABLED=true`, `API_KEY` no está vacía, `SERVER_BIND=127.0.0.1`,
  `PANEL_COOKIE_SECURE=false`, `PANEL_SINCE=2026-11-01` y
  `TZ=America/Santiago`
- **THEN** la configuración carga sin error

### Requirement: Validación de la configuración de fuentes de CVE

El arranque SHALL validar `CIRCL_BASE_URL`, `EUVD_BASE_URL`,
`CVE_SOURCE_TIMEOUT`, `CVE_SOURCE_CACHE_TTL` y `CVE_SOURCE_ORDER`. Las URLs SHALL
ser absolutas con esquema `http` o `https`, el timeout SHALL ser una duración
positiva de hasta 120 segundos, el TTL SHALL ser una duración positiva y el orden
SHALL listar fuentes conocidas sin duplicados. Un valor inválido SHALL impedir el
arranque con un mensaje que nombre la variable.

#### Scenario: URL inválida

- **WHEN** `CIRCL_BASE_URL=/api/cve` no es una URL absoluta
- **THEN** `Load` devuelve un error que menciona `CIRCL_BASE_URL`
- **AND** el servidor no arranca

#### Scenario: Timeout fuera de rango

- **WHEN** `CVE_SOURCE_TIMEOUT=5m`
- **THEN** `Load` devuelve un error que menciona `CVE_SOURCE_TIMEOUT`
- **AND** el servidor no arranca

#### Scenario: TTL no positivo

- **WHEN** `CVE_SOURCE_CACHE_TTL=0`
- **THEN** `Load` devuelve un error que menciona `CVE_SOURCE_CACHE_TTL`

#### Scenario: Orden con fuente desconocida

- **WHEN** `CVE_SOURCE_ORDER=circl,osv,euvd`
- **THEN** `Load` devuelve un error que menciona `CVE_SOURCE_ORDER` y `osv`

#### Scenario: Orden con duplicados

- **WHEN** `CVE_SOURCE_ORDER=circl,nvd,circl`
- **THEN** `Load` devuelve un error que menciona `CVE_SOURCE_ORDER`

#### Scenario: Configuración válida

- **WHEN** se define `CIRCL_BASE_URL=https://cve.circl.lu`,
  `EUVD_BASE_URL=https://euvdservices.enisa.europa.eu`, `CVE_SOURCE_TIMEOUT=20s`,
  `CVE_SOURCE_CACHE_TTL=24h` y `CVE_SOURCE_ORDER=circl,nvd,euvd`
- **THEN** la configuración carga sin error
- **AND** la cadena conserva ese orden

### Requirement: Validación del umbral de hosts sin reportar

`HOST_STALE_AFTER` SHALL ser una duración positiva de Go; vacío SHALL usar `24h`. Un
valor inválido o no positivo SHALL impedir el arranque con un mensaje que mencione
`HOST_STALE_AFTER`. El panel SHALL usar el valor cargado para decidir si un host está
sin reportar.

#### Scenario: Valor positivo

- **WHEN** se arranca el servidor con `HOST_STALE_AFTER=48h`
- **THEN** la configuración carga sin error y el panel usa 48 horas como umbral

#### Scenario: Valor vacío

- **WHEN** `HOST_STALE_AFTER` no está definida
- **THEN** la configuración carga sin error con umbral de 24 horas

#### Scenario: Valor inválido

- **WHEN** `HOST_STALE_AFTER=0s` o `HOST_STALE_AFTER=ayer`
- **THEN** `Load` devuelve un error que menciona `HOST_STALE_AFTER`
- **AND** el servidor no arranca
