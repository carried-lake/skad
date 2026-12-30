# Spec Delta

## MODIFIED Requirements

### Requirement: Página principal del panel

`GET /` SHALL mostrar el veredicto, el formulario de alta, la watchlist, la
tabla de CVEs que matchean y el bloque «Actividad reciente», en una sola página
HTML que carga el script propio de refresco en vivo. La watchlist SHALL
distinguir las entradas manuales de las generadas por escaneo, mostrar el host
de estas últimas y no ofrecer su baja desde el panel. La tabla SHALL ordenarse
por severidad descendente, fecha descendente con nulos al final y `cve_id`
ascendente, y SHALL tener como máximo 100 filas.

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
- **THEN** la página muestra una frase en español y responde 500
- **AND** con `SERVER_BIND` loopback muestra el detalle técnico dentro de un
  elemento expandible
- **AND** con `SERVER_BIND` público omite el detalle técnico del HTML

#### Scenario: Actividad reciente en la página principal

- **WHEN** hay escaneos o cambios de triaje recientes
- **THEN** la página muestra el bloque «Actividad reciente»
- **AND** la página carga `/static/panel-live.js` una sola vez
