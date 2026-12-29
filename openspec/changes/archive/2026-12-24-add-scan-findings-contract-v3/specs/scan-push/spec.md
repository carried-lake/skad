# Spec Delta: scan-push

## REMOVED Requirements

### Requirement: Payload de push v2 acotado

**Reason**: El agente ahora envía el escaneo con contrato v3, que incluye los
hallazgos CVE detectados con su versión instalada y la versión que corrige.

**Migration**: El servidor sigue aceptando escaneos v2 para agentes antiguos;
los agentes nuevos envían `contract_version=3` con el bloque `findings`.

## ADDED Requirements

### Requirement: Payload de push v3 con hallazgos

El push SHALL enviar a `POST /api/scans` un JSON con `contract_version=3`,
`host`, `agent_id`, `scanned_at`, `services`, `sources`, `findings` y metadatos
opcionales de SO. Cada hallazgo SHALL llevar `key`, `cve_id`, `service`,
`version`, `fixed_version` opcional, `severity`, `evidence` y `source`
opcional.

#### Scenario: Payload v3 con hallazgos

- **WHEN** se arma el push de un inventario con candidatos CVE en `actuar` y
  `revisar`
- **THEN** el JSON enviado declara `contract_version=3`
- **AND** el bloque `findings` incluye esos candidatos con `key`, `cve_id`,
  `service`, `version`, `severity` y `evidence`
- **AND** cada `fixed_version` y `source` disponible viaja en el hallazgo

#### Scenario: Hallazgo con versión instalada y versión corregida

- **WHEN** un candidato CVE tiene `InstalledVersion=2.4.62-1` y
  `FixedVersion=2.4.66-1`
- **THEN** el hallazgo enviado lleva `version=2.4.62-1`
- **AND** lleva `fixed_version=2.4.66-1`

#### Scenario: Solo CVEs visibles del agente

- **WHEN** el inventario tiene un candidato CVE y un candidato de exposición
- **THEN** el payload incluye el candidato CVE en `findings`
- **AND** no incluye el candidato de exposición
- **AND** no incluye CVEs ocultas por el nivel de severidad del agente

#### Scenario: Sin hallazgos CVE

- **WHEN** el inventario no tiene candidatos CVE visibles
- **THEN** el JSON incluye `"findings":[]`
- **AND** no omite el campo ni lo envía como `null`

#### Scenario: Servicios con y sin CPE

- **WHEN** el inventario tiene un servicio no interno con CPE y otro sin CPE
- **THEN** el payload conserva el CPE del primero y envía sin `cpe` al segundo
- **AND** excluye las unidades internas como `systemd-*` o `dbus`

#### Scenario: Metadatos de SO y fecha

- **WHEN** el inventario informa `distro`, `os_name`, `os_version` o
  `package_backend` y un `scanned_at` en otra zona horaria
- **THEN** el payload incluye los metadatos disponibles en el nivel superior
- **AND** envía `scanned_at` en RFC 3339 UTC

#### Scenario: Campos fuera del contrato

- **WHEN** se arma el push de un inventario con `priority`, `changes` o
  `warnings`
- **THEN** el payload v3 no incluye esos campos como bloques de primer nivel
