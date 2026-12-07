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

Para un hallazgo CVE, el plan SHALL adaptar el comando de actualización a la
familia detectada: Debian/Ubuntu usa `apt`, Arch usa `pacman -Syu` porque no
admite actualizaciones parciales y Windows/MSRC indica la actualización
acumulativa o KB. Si la familia es desconocida o el backend no se reconoce, el
plan SHALL dar pasos genéricos de actualización sin inventar un gestor de
paquetes.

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
referencia. La edición de `authorized_keys` o de la configuración del servicio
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
