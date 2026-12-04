# host-exposure Specification

## Purpose

Detectar brechas de configuración del host que no tienen CVE pero que un
atacante puede usar para entrar o sacar información.

## Requirements

### Requirement: Telnet a la escucha

El sistema SHALL reportar un hallazgo cuando haya un servicio escuchando en TCP
23, con severidad alta si el ámbito es `todas` y media si es `red` o
`loopback`.

#### Scenario: Telnet en todas las interfaces

- **WHEN** hay un socket en `0.0.0.0:23`
- **THEN** se reporta un hallazgo de severidad alta con la línea de `ss` como evidencia

#### Scenario: Telnet solo local

- **WHEN** hay un socket en `127.0.0.1:23`
- **THEN** se reporta un hallazgo de severidad media

### Requirement: Accesos SSH sin uso

El sistema SHALL reportar con severidad media las llaves de `authorized_keys` y
los usuarios con acceso SSH sin conexión registrada en más de un umbral
configurable (2 años por defecto), usando `lastlog`, `lastlog2` o `wtmp`, y
SHALL indicar qué fuente usó.

#### Scenario: Usuario sin conexión en más de dos años

- **WHEN** un usuario con llaves en `authorized_keys` tiene su último acceso hace más de 2 años
- **THEN** se reporta un hallazgo de severidad media con el usuario, la fecha y la fuente

#### Scenario: Sin registro de accesos

- **WHEN** no está disponible ninguna de las fuentes de últimos accesos
- **THEN** el sistema lo informa y no reporta usuarios como inactivos

### Requirement: Servicios en todas las interfaces

El sistema SHALL reportar con severidad media cada servicio cuyo ámbito sea
`todas`, y SHALL NOT reportar servicios con ámbito `loopback`.

#### Scenario: Base de datos en todas las interfaces

- **WHEN** un servicio escucha en `0.0.0.0`
- **THEN** se reporta un hallazgo de severidad media con el puerto y el servicio

#### Scenario: Servicio solo local

- **WHEN** un servicio escucha solo en `127.0.0.1`
- **THEN** no se reporta hallazgo por ámbito

### Requirement: Permisos declarados

El sistema SHALL funcionar sin privilegios de root y SHALL declarar qué
revisiones quedaron incompletas por falta de permisos (por ejemplo, leer el
`authorized_keys` de otros usuarios o `wtmp`), en vez de reportarlas como sin
hallazgos.

#### Scenario: Ejecución sin root

- **WHEN** el escáner corre como usuario normal y no puede leer el `authorized_keys` de otro usuario
- **THEN** la revisión de SSH se marca como incompleta e indica el permiso que faltó
