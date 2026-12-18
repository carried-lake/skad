# Spec Delta

## ADDED Requirements

### Requirement: Plan de CVE ya cubierta por la versión instalada

Cuando la versión instalada de un hallazgo CVE sea igual o posterior a la
versión corregida, o su estado no sea `afecta`, el plan SHALL NOT proponer
actualizar el paquete ni mostrar un comando que apunte a una versión anterior.
En su lugar SHALL indicar que la versión instalada ya cubre el hallazgo y que
no hay actualización pendiente.

#### Scenario: Versión instalada posterior a la corregida

- **WHEN** el hallazgo tiene versión instalada 2.4.71 y versión corregida 2.4.69
- **THEN** el plan no dice "Actualizar apache2 a 2.4.69"
- **AND** no muestra un comando `apt` que instale esa versión
- **AND** indica que la versión instalada ya cubre el hallazgo o no requiere actualización

#### Scenario: CVE no afecta

- **WHEN** el estado de la CVE no es `afecta`
- **THEN** el plan no propone un paso de actualización del paquete
- **AND** no presenta la CVE como un hallazgo a corregir

#### Scenario: Versión instalada anterior a la corregida

- **WHEN** el hallazgo está afectado, la versión instalada es 2.4.68 y la corregida es 2.4.69
- **THEN** el plan conserva el paso de actualizar el paquete a 2.4.69 con el comando de la familia detectada

#### Scenario: Determinismo

- **WHEN** el plan se genera dos veces con el mismo hallazgo y entorno
- **THEN** el resumen, el orden de los pasos y los comandos son idénticos
