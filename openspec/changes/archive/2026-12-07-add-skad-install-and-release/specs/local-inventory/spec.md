# Spec Delta: local-inventory

## Purpose

Resolver el mapping curado sin depender del directorio actual, para que un
binario instalado funcione desde cualquier carpeta sin archivos adicionales.

## ADDED Requirements

### Requirement: Resolución del mapping curado

El mapping SHALL resolverse en este orden: ruta de `--mapping`, archivo por
defecto `demo/mapping.json` y mapping embebido en el binario. Una ruta explícita
que falle SHALL propagar el error y SHALL NOT usar el respaldo. El mapping
embebido SHALL ser una copia del archivo por defecto y un test SHALL verificar
que ambos coinciden.

#### Scenario: Binario instalado fuera del repo

- **WHEN** se ejecuta `skad inventory --fixtures --json` desde un directorio sin
  `demo/mapping.json`
- **THEN** el inventario se resuelve con el mapping embebido
- **AND** los productos mapeados y sus conteos coinciden con los del repo

#### Scenario: Ruta explícita inválida

- **WHEN** se ejecuta `inventory --mapping=/ruta/inexistente.json`
- **THEN** el comando falla con el error del archivo
- **AND** no se usa el mapping embebido

#### Scenario: Archivo por defecto disponible

- **WHEN** existe `demo/mapping.json` en el directorio actual
- **THEN** se usa ese archivo antes que la copia embebida
