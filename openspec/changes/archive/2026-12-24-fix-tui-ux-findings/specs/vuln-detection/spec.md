# Spec Delta

## ADDED Requirements

### Requirement: Severidad faltante completada por metadatos

Cuando una CVE detectada o del catálogo no tenga severidad (vacía o `sin dato`),
el sistema SHALL consultarla a las fuentes de metadatos configuradas (CIRCL,
NVD o EUVD según el orden disponible) y usar la primera severidad obtenida,
registrando la fuente. La selección de CVEs a resolver SHALL priorizar las que
no tienen severidad y están en KEV o tienen EPSS, para que el límite de
metadatos no las omita. Si ninguna fuente la aporta, SHALL conservar `sin dato`
sin inventarla.

#### Scenario: CVE en KEV sin severidad en el catálogo

- **WHEN** CVE-2020-1472 está en KEV con EPSS y el catálogo la trae con severidad `sin dato`
- **THEN** la fuente de metadatos disponible aporta su severidad
- **AND** el catálogo actualizado muestra esa severidad con la procedencia registrada en `severity_by_source`
- **AND** la fila conserva KEV y EPSS

#### Scenario: Límite de metadatos prioriza las faltantes

- **WHEN** hay más CVEs que el límite de metadatos y una CVE sin severidad está en KEV o tiene EPSS
- **THEN** esa CVE queda incluida entre los IDs consultados antes de agotar el límite
- **AND** su severidad se completa si la fuente responde

#### Scenario: Ninguna fuente aporta severidad

- **WHEN** las fuentes de metadatos no devuelven severidad para una CVE faltante
- **THEN** la CVE conserva `sin dato`
- **AND** no se infiere severidad desde KEV o EPSS

#### Scenario: Fixtures sin red

- **WHEN** se ejecuta con `--fixtures`
- **THEN** los metadatos salen de los archivos de fixtures sin llamadas de red
- **AND** CVE-2020-1472 recibe la severidad de ejemplo de forma determinista
