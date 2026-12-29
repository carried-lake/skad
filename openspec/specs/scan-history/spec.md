# scan-history Specification

## Purpose

Guardar cada escaneo localmente para poder decir qué cambió desde el anterior.

## Requirements

### Requirement: Persistencia local de escaneos

El sistema SHALL guardar cada escaneo en SQLite con su fecha, el inventario,
los hallazgos y la fecha de cada fuente usada.

#### Scenario: Escaneo guardado

- **WHEN** termina un escaneo
- **THEN** queda guardado en el archivo SQLite local con su fecha

### Requirement: Diff entre escaneos

El sistema SHALL comparar el escaneo actual con el anterior y SHALL marcar cada
hallazgo como nuevo, resuelto o cambiado. Un hallazgo cambia cuando cambia su
severidad, su prioridad o su marca de explotación.

#### Scenario: Hallazgo nuevo y resuelto

- **WHEN** un CVE aparece en el escaneo actual y otro desaparece respecto del anterior
- **THEN** el primero se marca como nuevo y el segundo como resuelto

#### Scenario: CVE que entra al KEV

- **WHEN** un CVE presente en ambos escaneos pasa a estar en el KEV
- **THEN** se marca como cambiado

#### Scenario: Primer escaneo

- **WHEN** no existe un escaneo anterior
- **THEN** el diff informa "sin escaneo anterior" y no marca hallazgos como nuevos

### Requirement: Escaneo por ciclo de watch

Cada ciclo de `watch` SHALL guardar su escaneo con la fecha, el inventario, los
hallazgos y las fuentes, igual que `inventory`. Si el guardado falla, el ciclo
SHALL NOT emitir alertas ni resumen para evitar avisos sobre un estado que no
quedó persistido.

#### Scenario: Ciclo guardado

- **WHEN** un ciclo de `watch` termina bien
- **THEN** el escaneo queda en SQLite y el diff usa el escaneo anterior

#### Scenario: Guardado fallido

- **WHEN** `SaveScan` falla en un ciclo
- **THEN** el ciclo registra el error y no encola eventos
- **AND** el siguiente ciclo exitoso compara contra el último escaneo guardado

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
