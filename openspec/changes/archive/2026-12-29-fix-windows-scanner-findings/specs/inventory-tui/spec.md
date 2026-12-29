# Spec Delta

## ADDED Requirements

### Requirement: Banner con todos los avisos

La TUI SHALL mostrar todos los warnings del inventario en el banner, uno por
línea y truncado al ancho disponible, ajustando la altura del cuerpo; ningún
warning SHALL quedar oculto por otro.

#### Scenario: Varios warnings visibles a la vez

- **WHEN** el inventario Windows trae un warning de MSRC y otro de revisión SSH incompleta
- **THEN** el banner muestra ambos en líneas distintas
- **AND** el aviso de SSH incompleta es visible en la cabecera

#### Scenario: Banner de un solo warning

- **WHEN** la TUI muestra un único warning de base no disponible
- **THEN** el banner conserva una línea con el aviso
- **AND** el cuerpo usa la altura restante
