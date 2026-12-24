# Spec Delta

## ADDED Requirements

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
