# Spec Delta

## ADDED Requirements

### Requirement: Entorno de ejecución en la pantalla de triage

La pantalla de hallazgos priorizados SHALL mostrar el entorno de ejecución
junto a la familia/backend de paquetes: `host` o el runtime del contenedor
(`podman`, `docker` o `contenedor`). El detalle SHALL indicar cuando el
servicio del hallazgo es un contenedor. Los fixtures SHALL rotularse como tales
y SHALL NOT simular el contenedor real donde corre la prueba.

#### Scenario: Host Linux

- **WHEN** la TUI carga un escaneo real en Debian
- **THEN** la pantalla de triage muestra `debian/dpkg · host`

#### Scenario: Dentro de un contenedor

- **WHEN** la TUI corre dentro de un contenedor podman
- **THEN** la pantalla de triage muestra `· contenedor podman`

#### Scenario: Detalle de un servicio contenedor

- **WHEN** el hallazgo seleccionado pertenece a un servicio descubierto como
  contenedor
- **THEN** el detalle lo marca como contenedor e incluye su nombre o imagen

#### Scenario: Fixtures

- **WHEN** la TUI carga `--fixtures`
- **THEN** la etiqueta de entorno dice `fixtures/...` y `host`
- **AND** no refleja un contenedor real aunque la prueba corra dentro de uno

### Requirement: Solución coherente con el entorno

El panel Solución SHALL mostrar el plan del entorno resuelto e incluir su línea
de contexto. SHALL NOT mostrar comandos de un entorno distinto: `ufw` o `ss` en
Windows, comandos de host para un paquete de contenedor, o `ufw`/`systemd`
cuando skad corre dentro de un contenedor.

#### Scenario: Exposición en Windows

- **WHEN** el hallazgo es de exposición y el entorno es Windows
- **THEN** el panel muestra referencias PowerShell o `netsh`
- **AND** no muestra `ss` ni `ufw`

#### Scenario: CVE de un contenedor

- **WHEN** el hallazgo CVE pertenece a un servicio contenedor
- **THEN** el panel muestra pasos sobre la imagen o el contenedor
- **AND** no muestra `apt` ni `pacman` del host

#### Scenario: skad dentro de un contenedor

- **WHEN** la TUI corre dentro de un contenedor y muestra un hallazgo de
  exposición
- **THEN** el panel evita `ufw` y `systemd`
- **AND** indica actuar sobre la imagen o el despliegue

#### Scenario: Sin recomendación

- **WHEN** el tipo de hallazgo no tiene guía para el entorno detectado
- **THEN** el panel lo dice explícitamente
- **AND** no inventa comandos
