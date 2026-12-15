# Spec Delta

## MODIFIED Requirements

### Requirement: Alta y baja de ítems con etiqueta única

El store SHALL listar, crear y dar de baja lógicamente ítems de watchlist. La
etiqueta SHALL ser única entre ítems activos (`deleted_at IS NULL`) sin
distinguir mayúsculas ni espacios; un duplicado activo SHALL devolver un error
tipado que el llamador pueda distinguir de un fallo de base. La baja SHALL
marcar `deleted_at` y conservar la fila para auditoría, de modo que la etiqueta
pueda reutilizarse después.

#### Scenario: Etiqueta duplicada

- **WHEN** existe `PHP` activo y se crea otro ítem con etiqueta ` php `
- **THEN** el alta falla con el error de etiqueta duplicada
- **AND** la watchlist activa conserva un solo ítem

#### Scenario: Baja de un ítem

- **WHEN** se borra un ítem existente
- **THEN** el ítem queda con `deleted_at` y desaparece del listado activo
- **AND** sus aliases dejan de participar del matching activo

#### Scenario: Reutilizar etiqueta tras la baja

- **WHEN** se crea un ítem nuevo con la etiqueta de un ítem borrado
- **THEN** el alta tiene éxito y crea una fila activa nueva
- **AND** la fila borrada se conserva con su `deleted_at`

#### Scenario: Baja de un ítem inexistente

- **WHEN** se borra un identificador que no existe o ya estaba borrado
- **THEN** el store devuelve el error de no encontrado

### Requirement: Ítems de watchlist generados por escaneo

La watchlist SHALL distinguir el origen `manual` del origen `scan`. Un ítem de
origen `scan` SHALL llevar el host del escaneo, usar la etiqueta normalizada
`<host>/<servicio>` y modo `exact`; la etiqueta SHALL ser única solo entre ítems
activos de toda la watchlist. El reemplazo de los ítems `scan` SHALL ser atómico
por host y marcar `deleted_at` en los reemplazados, sin tocar los ítems
manuales ni los de otros hosts. La baja manual SHALL rechazar ítems de origen
`scan` y marcar `deleted_at` en los manuales.

#### Scenario: Mismo servicio en dos hosts

- **WHEN** se ingieren escaneos de `ci-web-01` y `ci-db-01` que incluyen
  `nginx`
- **THEN** existen dos ítems activos: `ci-web-01/nginx` y `ci-db-01/nginx`
- **AND** cada uno conserva su host

#### Scenario: Reemplazo de un host

- **WHEN** se ingiere un nuevo escaneo del mismo host sin un servicio anterior
- **THEN** el ítem de ese servicio queda con `deleted_at` y desaparece de la
  watchlist activa
- **AND** los ítems manuales y los de otros hosts no cambian

#### Scenario: Colisión con etiqueta manual

- **WHEN** ya existe un ítem manual activo con etiqueta `ci-web-01/nginx` y el
  escaneo intenta crear la misma etiqueta
- **THEN** el reemplazo falla con un error tipado de etiqueta en conflicto
- **AND** la watchlist conserva el ítem manual y el estado anterior del host

#### Scenario: Baja manual de un ítem de escaneo

- **WHEN** se intenta borrar por la vía manual un ítem de origen `scan`
- **THEN** el store devuelve un error tipado de operación no permitida
- **AND** el ítem sigue activo en la watchlist

#### Scenario: Ítems manuales sin host

- **WHEN** se crea un ítem por el formulario o el seed
- **THEN** queda con origen `manual` y sin host
- **AND** el matching y la baja se comportan como antes

## ADDED Requirements

### Requirement: Lecturas y matching ignoran ítems borrados

El listado, el matching del panel, el detalle de CVE, los conteos de matches y
la comprobación de conflictos de etiquetas y aliases SHALL considerar solo
ítems con `deleted_at IS NULL`; ninguna lectura SHALL devolver ítems ni aliases
de filas borradas.

#### Scenario: Listado sin ítems borrados

- **WHEN** la watchlist tiene un ítem activo y uno con `deleted_at`
- **THEN** `List` devuelve solo el activo
- **AND** el ítem borrado no aparece en el panel

#### Scenario: Matching sin etiquetas borradas

- **WHEN** una CVE matcheaba con un ítem que luego se borró
- **THEN** la CVE deja de aparecer por esa etiqueta
- **AND** los conteos de matches y de la etiqueta excluyen la fila borrada

#### Scenario: Alias de ítem borrado

- **WHEN** se intenta crear un ítem nuevo con un alias que pertenecía a un ítem
  borrado
- **THEN** el alta no se bloquea por ese alias
- **AND** el alias del ítem borrado no participa del matching
