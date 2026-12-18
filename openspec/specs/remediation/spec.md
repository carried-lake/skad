# remediation Specification

## Purpose

Genera recomendaciones, pasos y comandos de referencia para resolver un
hallazgo del escáner local, a partir de los datos que ya produjo el escaneo y
de la familia/backend de paquetes del host, sin ejecutar acciones ni consultar
la red.

## Requirements

### Requirement: Plan de remediación por hallazgo

Todo hallazgo SHALL producir un plan con un resumen accionable y una lista
ordenada de pasos. El plan SHALL ser determinista para la misma entrada, SHALL
NOT ejecutar comandos ni consultar la red, y SHALL NOT inventar versiones,
rutas, KB ni nombres de servicio que no estén en los datos del hallazgo o del
host.

#### Scenario: Plan para una CVE con versión corregida

- **WHEN** el hallazgo es una CVE con paquete y versión corregida conocidos
- **THEN** el plan nombra el paquete y la versión corregida
- **AND** incluye al menos un paso de actualización y uno de verificación

#### Scenario: Plan para un hallazgo de exposición

- **WHEN** el hallazgo es de tipo Telnet, SSH sin uso o servicio en todas las
  interfaces
- **THEN** el plan incluye pasos para identificar, corregir y verificar la
  exposición
- **AND** el resumen indica qué configuración se debe cambiar

#### Scenario: Determinismo

- **WHEN** se genera el plan dos veces con el mismo hallazgo y el mismo entorno
- **THEN** el resumen, el orden de los pasos y los comandos son idénticos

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

### Requirement: CVE sin versión corregida

Cuando una CVE no trae versión corregida, el plan SHALL decir explícitamente
que la fuente no publica una versión que corrija el hallazgo y SHALL proponer
revisar el aviso del proveedor y reducir la exposición. El plan SHALL NOT
mostrar un comando de actualización cuya versión destino no puede verificar.

#### Scenario: Sin versión corregida

- **WHEN** el hallazgo es una CVE con `FixedVersion` vacía
- **THEN** el plan indica que no hay versión corregida publicada
- **AND** propone revisar el aviso del proveedor y mitigar la exposición
- **AND** no incluye un comando `apt` ni `pacman` de actualización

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
