# Spec Delta

## ADDED Requirements

### Requirement: Entorno de ejecución host o contenedor

El descubrimiento SHALL determinar si el proceso corre en un host o en un
contenedor y, cuando sea posible, el runtime (`podman`, `docker`), a partir de
variables del entorno y marcadores del sistema. La detección SHALL ser
inyectable en pruebas, SHALL NOT agregar campos al JSON de inventario y, sin
evidencia, SHALL declarar host en Linux y Windows.

#### Scenario: Contenedor podman

- **WHEN** el entorno declara `container=podman` o existe
  `/run/.containerenv`
- **THEN** el entorno de ejecución es `contenedor podman`

#### Scenario: Contenedor docker

- **WHEN** existe `/.dockerenv` o el cgroup de PID 1 nombra `docker`
- **THEN** el entorno de ejecución es `contenedor docker`

#### Scenario: Sin evidencia de contenedor

- **WHEN** no hay variables ni marcadores de contenedor
- **THEN** el entorno de ejecución es `host`

#### Scenario: Windows

- **WHEN** el binario corre con `GOOS=windows` y no hay marcadores de
  contenedor
- **THEN** el entorno de ejecución es `host windows`

#### Scenario: Fixtures

- **WHEN** se ejecuta con `--fixtures`
- **THEN** el entorno de ejecución es `host` y queda marcado como fixtures
- **AND** no depende de si la prueba corre dentro de un contenedor real
