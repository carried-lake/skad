# Spec Delta

## ADDED Requirements

### Requirement: Identidad de agente en el inventario JSON

El JSON de `inventory --json` SHALL declarar `contract_version=2` e incluir un
`agent_id` persistente del agente además de `host` y `scanned_at`. El mismo
agente sobre la misma base local SHALL conservar el `agent_id` entre corridas y
una base local distinta SHALL generar un `agent_id` diferente.

#### Scenario: Inventario con contrato v2

- **WHEN** se ejecuta `inventory --fixtures --json`
- **THEN** el nivel superior incluye `contract_version=2` y `agent_id`
- **AND** `agent_id` es un UUID v4 válido
- **AND** el resto del contrato de inventario y servicios se conserva

#### Scenario: Identidad estable

- **WHEN** se ejecuta `inventory --json` dos veces con el mismo `--db`
- **THEN** ambos JSON devuelven el mismo `agent_id`

#### Scenario: Base local distinta

- **WHEN** se ejecuta `inventory --json` con dos archivos `--db` distintos
- **THEN** cada JSON devuelve un `agent_id` distinto
