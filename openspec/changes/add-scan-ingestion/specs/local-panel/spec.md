# Spec Delta: local-panel

## MODIFIED Requirements

### Requirement: Página principal del panel

`GET /` SHALL mostrar el veredicto, el formulario de alta, la watchlist y la
tabla de CVEs que matchean, en una sola página HTML sin JavaScript. La
watchlist SHALL distinguir las entradas manuales de las generadas por escaneo,
mostrar el host de estas últimas y no ofrecer su baja desde el panel. La tabla
SHALL ordenarse por severidad descendente, fecha descendente con nulos al final
y `cve_id` ascendente, y SHALL tener como máximo 100 filas.

#### Scenario: Watchlist con matches

- **WHEN** existe al menos una etiqueta y una CVE que matchea
- **THEN** la tabla muestra CVE, etiquetas, severidad, CVSS y fecha
- **AND** una CVE con varios productos aparece una sola vez con todas sus
  etiquetas

#### Scenario: Entradas manuales y de escaneo

- **WHEN** la watchlist tiene un ítem manual y uno generado por un escaneo de
  `ci-web-01`
- **THEN** ambas entradas aparecen con su origen visible
- **AND** la de escaneo muestra el host `ci-web-01`

#### Scenario: Entrada de escaneo sin baja

- **WHEN** se abre la watchlist con una entrada de origen `scan`
- **THEN** esa entrada no muestra el enlace de baja
- **AND** las entradas manuales conservan su baja con confirmación

#### Scenario: Panel vacío

- **WHEN** la watchlist no tiene ítems
- **THEN** la página invita a agregar PHP, Apache o PostgreSQL
- **AND** el formulario de alta sigue visible

#### Scenario: Error de base

- **WHEN** el store falla al listar la watchlist o los matches
- **THEN** la página muestra una frase en español y el detalle técnico dentro de
  un elemento expandible
- **AND** responde 500

### Requirement: Frescura y sync manual

El panel SHALL mostrar la última corrida de sincronización de CVEs registrada en
`sync_runs` y SHALL distinguir nunca sincronizado, última corrida correcta y
última corrida fallida. Además, SHALL mostrar por host la frescura del último
escaneo ingerido: fecha del escaneo, servicios mapeados y sin mapear, y la fecha
de cada fuente informada por el escáner, separada de la frescura global de CVEs.
`POST /panel/sync` SHALL disparar una ingesta manual de CVEs, registrar su
resultado en `sync_runs` y no duplicar una ingesta ya en curso.

#### Scenario: Sin sincronizaciones

- **WHEN** `sync_runs` no tiene filas de tipo `cves`
- **THEN** el veredicto dice `Nunca se sincronizó`

#### Scenario: Última corrida correcta

- **WHEN** la última corrida terminó con estado `ok`
- **THEN** el veredicto muestra hace cuánto fue y cuántos ítems procesó

#### Scenario: Sync simultánea

- **WHEN** ya hay una ingesta de CVEs en curso y se envía `POST /panel/sync`
- **THEN** el panel informa que la sync ya está corriendo
- **AND** no se lanza una segunda ingesta

#### Scenario: Host sin escaneos

- **WHEN** no se ingirió ningún escaneo del host
- **THEN** la frescura del host dice `Sin escaneos`

#### Scenario: Host con escaneo

- **WHEN** el host tiene un escaneo aceptado
- **THEN** el panel muestra hace cuánto fue, los servicios mapeados y sin mapear
- **AND** muestra la fecha de cada fuente del escáner

#### Scenario: Escaneo más nuevo

- **WHEN** se ingiere un escaneo más nuevo del mismo host
- **THEN** la frescura del host se actualiza a ese escaneo
- **AND** las fechas de las fuentes se reemplazan, no se mezclan con las del
  escaneo anterior
