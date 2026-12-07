# Spec Delta: inventory-tui

## MODIFIED Requirements

### Requirement: Detalle de CVEs

El detalle SHALL mostrar por separado lo que dice cada fuente (distro nativa
`osv` o `arch-asa`, MSRC, NVD, KEV, EPSS y CSIRT), la versión instalada, la
versión que corrige y el ámbito de escucha del servicio; el popup SHALL mostrar
la descripción completa y permitir desplazarla.

#### Scenario: Detalle de un producto con CVEs

- **WHEN** se selecciona `apache2`
- **THEN** el detalle muestra sus CVEs detectadas con severidad, versión que
  corrige y la fecha de la fuente nativa

#### Scenario: Detalle de un CVE con varias fuentes

- **WHEN** se selecciona un CVE presente en KEV con EPSS conocido
- **THEN** el detalle muestra la severidad de cada fuente, la fecha de alta en
  KEV, el EPSS y la versión que corrige

#### Scenario: Detalle de una CVE de Windows

- **WHEN** se selecciona una CVE detectada por MSRC
- **THEN** el detalle muestra la severidad de `msrc`, el KB o build que corrige y
  la fecha del caché MSRC

#### Scenario: Detalle de un CVE alertado en Chile

- **WHEN** se selecciona un CVE que aparece en una alerta del CSIRT
- **THEN** el detalle muestra el código, la fecha y el título de la alerta
- **AND** el popup muestra la misma marca y la URL de la alerta

#### Scenario: Detalle sin fuente CSIRT

- **WHEN** las alertas del CSIRT no se cargaron
- **THEN** el detalle dice "sin datos" y no presenta la CVE como no alertada

#### Scenario: Detalle de un hallazgo de exposición

- **WHEN** se selecciona un hallazgo de Telnet o de SSH sin uso
- **THEN** el detalle muestra la evidencia y la fuente usada (por ejemplo, `wtmp`
  o `security-log-4624`)

#### Scenario: Detalle de una fuente desactualizada

- **WHEN** OSV, el tracker de Arch o MSRC se usó desde el caché
- **THEN** el detalle muestra la fecha del caché y no la fecha actual

#### Scenario: Descripción larga en el popup

- **WHEN** la descripción de una CVE no cabe en el popup
- **THEN** el texto se envuelve y `j`/`k` o `pgup`/`pgdown` permiten recorrerlo
  completo
- **AND** `esc` cierra el popup y reinicia el desplazamiento

#### Scenario: Ayuda

- **WHEN** se pulsa `?`
- **THEN** se abre un modal con las teclas y la aclaración de que `0/N` no
  significa que el servicio sea seguro
