# Spec Delta

## ADDED Requirements

### Requirement: Preferencia del historial nuevo poblado

El sistema SHALL resolver la ruta del historial local prefiriendo un archivo
nuevo regular con contenido sobre el historial heredado.

#### Scenario: Historial nuevo poblado

- **WHEN** el historial nuevo existe, es un archivo regular con contenido y el
  historial heredado también existe
- **THEN** la ruta resuelta es el historial nuevo

### Requirement: Adopción del historial heredado

El sistema SHALL adoptar el historial heredado cuando el historial nuevo no
existe o existe vacío y el heredado es un archivo regular; un candidato heredado
que no sea archivo regular SHALL ignorarse y se SHALL devolver la ruta nueva.

#### Scenario: Historial nuevo vacío con heredado poblado

- **WHEN** el historial nuevo es un archivo regular vacío y el heredado es un
  archivo regular con contenido
- **THEN** la ruta resuelta es el historial heredado

#### Scenario: Historial nuevo ausente

- **WHEN** el historial nuevo no existe y el heredado es un archivo regular
- **THEN** la ruta resuelta es el historial heredado

#### Scenario: Historial heredado no regular

- **WHEN** el historial nuevo no existe o está vacío y la ruta heredada no es
  un archivo regular
- **THEN** la ruta resuelta es el historial nuevo

### Requirement: Errores de estadística visibles

El sistema SHALL devolver un error que nombre la ruta evaluada cuando el
estadística de un candidato falla por una causa distinta de «no existe».

#### Scenario: Error al estadística del historial nuevo

- **WHEN** el estadística del historial nuevo falla con permiso denegado
- **THEN** la resolución devuelve un error que menciona esa ruta

#### Scenario: Error al estadística del historial heredado

- **WHEN** el historial nuevo no existe o está vacío y el estadística del
  historial heredado falla con permiso denegado
- **THEN** la resolución devuelve un error que menciona esa ruta
