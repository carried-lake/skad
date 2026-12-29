# Spec Delta

## MODIFIED Requirements

### Requirement: Guía de CVEs según la familia de paquetes

Para un hallazgo CVE, el plan SHALL adaptar la actualización a la familia
detectada y al objetivo: Debian/Ubuntu usa `apt`, Arch usa `pacman -Syu` porque
no admite actualizaciones parciales, y Windows/MSRC indica la actualización
acumulativa o KB. Si el hallazgo pertenece a un servicio contenedor, el plan
SHALL proponer actualizar o reconstruir la imagen y recrear el contenedor en
vez de actualizar el host. Si la familia es desconocida, el plan SHALL dar
pasos genéricos sin inventar un gestor.

#### Scenario: Debian o Ubuntu

- **WHEN** la familia es `debian` y el backend es `dpkg`
- **THEN** el plan muestra un comando `apt install --only-upgrade <paquete>`
- **AND** indica verificar la versión instalada después de actualizar

#### Scenario: Arch

- **WHEN** la familia es `arch` y el backend es `pacman`
- **THEN** el plan muestra `pacman -Syu` como actualización completa
- **AND** advierte que no se actualiza un paquete aislado

#### Scenario: Windows

- **WHEN** la familia es `windows` y la fuente es MSRC
- **THEN** el plan menciona la KB o el build corregido del hallazgo
- **AND** indica instalar la actualización desde Windows Update y reiniciar

#### Scenario: Familia desconocida

- **WHEN** la familia es desconocida o vacía, o el backend no se reconoce
- **THEN** el plan describe actualizar el paquete a la versión corregida
- **AND** no muestra un comando de un gestor que no se pudo detectar

#### Scenario: CVE en un contenedor

- **WHEN** el hallazgo CVE pertenece a un servicio contenedor descubierto
- **THEN** el plan nombra el contenedor y su imagen
- **AND** propone actualizar o reconstruir la imagen y recrear el contenedor
- **AND** no propone `apt` ni `pacman` del host

#### Scenario: skad dentro de un contenedor

- **WHEN** skad se ejecuta dentro de un contenedor y el hallazgo es de un
  paquete del propio contenedor
- **THEN** el plan propone corregir la imagen o el despliegue
- **AND** advierte que actualizar el paquete dentro del contenedor es efímero

### Requirement: Pasos para hallazgos de exposición

Para Telnet, SSH sin uso y servicios en todas las interfaces, el plan SHALL
proponer pasos verificables con comandos de solo lectura o de firewall de
referencia, adaptados al entorno: Linux host usa `ss` y `ufw`, Windows usa
PowerShell/`netsh`, y un contenedor usa su runtime y la publicación de puertos
del host. La edición de `authorized_keys` o de la configuración del servicio
SHALL presentarse como una acción manual, nunca como una ejecución automática.

#### Scenario: Telnet

- **WHEN** el hallazgo es Telnet en TCP 23
- **THEN** el plan propone identificar el proceso con `ss`, deshabilitar el
  servicio o bloquear el puerto y verificar que ya no escucha

#### Scenario: SSH sin uso

- **WHEN** el hallazgo es una llave SSH sin conexiones recientes
- **THEN** el plan indica revisar y quitar la llave del `authorized_keys`
  señalado en la evidencia como acción manual
- **AND** sugiere deshabilitar la cuenta si el acceso ya no se necesita

#### Scenario: Servicio en todas las interfaces

- **WHEN** el hallazgo es un servicio escuchando en `0.0.0.0` o `todas`
- **THEN** el plan propone limitarlo a loopback o a la red interna
- **AND** propone restringirlo con el firewall si debe seguir siendo público

#### Scenario: Telnet en Windows

- **WHEN** el entorno es Windows y el hallazgo es Telnet en TCP 23
- **THEN** el plan identifica el proceso con `Get-NetTCPConnection`
- **AND** propone bloquear el puerto con `New-NetFirewallRule`
- **AND** verifica con `Get-NetTCPConnection` que ya no escucha

#### Scenario: Puerto publicado por un contenedor

- **WHEN** el hallazgo es un servicio contenedor escuchando en todas las
  interfaces
- **THEN** el plan propone ajustar la publicación de puertos en el runtime o
  el firewall del host
- **AND** verifica el puerto dentro del contenedor y en el host
- **AND** no propone `ufw` dentro del contenedor

#### Scenario: skad dentro de un contenedor

- **WHEN** skad se ejecuta dentro de un contenedor y hay un hallazgo de
  exposición
- **THEN** el plan evita `ufw`, `systemd` y reinicios del host
- **AND** indica corregir la imagen o el despliegue y verificar desde el host

## ADDED Requirements

### Requirement: Contexto de entorno en el plan

Todo plan SHALL declarar en una línea de contexto el entorno aplicado:
familia/backend y `host` o `contenedor` con su runtime. El plan SHALL ser
determinista para el mismo hallazgo y entorno. Cuando el entorno no se pueda
determinar, SHALL declarar `desconocido` y usar pasos genéricos sin inventar
comandos.

#### Scenario: Host Debian

- **WHEN** el plan se genera en un host `debian/dpkg`
- **THEN** la línea de contexto dice `debian/dpkg · host`

#### Scenario: Contenedor podman

- **WHEN** skad se ejecuta dentro de un contenedor podman
- **THEN** la línea de contexto incluye `contenedor podman`

#### Scenario: Entorno desconocido

- **WHEN** no se detecta ni familia ni runtime
- **THEN** la línea de contexto dice `desconocido`
- **AND** el plan usa pasos genéricos sin comandos de un gestor o firewall
  inventado
