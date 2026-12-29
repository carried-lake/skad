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
configurable (2 años por defecto). En Linux SHALL usar `lastlog`, `lastlog2` o
`wtmp`; en Windows SHALL usar el registro de eventos de seguridad (4624) y las
rutas de OpenSSH for Windows. SHALL indicar qué fuente usó.

#### Scenario: Usuario sin conexión en más de dos años

- **WHEN** un usuario con llaves en `authorized_keys` tiene su último acceso hace más de 2 años
- **THEN** se reporta un hallazgo de severidad media con el usuario, la fecha y la fuente

#### Scenario: Sin registro de accesos

- **WHEN** no está disponible ninguna de las fuentes de últimos accesos
- **THEN** el sistema lo informa y no reporta usuarios como inactivos

#### Scenario: OpenSSH for Windows con registro disponible

- **WHEN** existe `authorized_keys` de OpenSSH y el evento 4624 muestra el último acceso hace más de 2 años
- **THEN** se reporta el hallazgo con la fuente `security-log-4624`

#### Scenario: OpenSSH for Windows sin auditoría

- **WHEN** el registro de seguridad no está disponible o la auditoría de inicio de sesión está deshabilitada
- **THEN** la revisión queda incompleta y no se reporta al usuario como inactivo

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

El sistema SHALL funcionar sin privilegios de root o administrador y SHALL
declarar qué revisiones quedaron incompletas por falta de permisos (por ejemplo,
leer el `authorized_keys` de otros usuarios, `wtmp` o el registro de seguridad de
Windows), en vez de reportarlas como sin hallazgos.

#### Scenario: Ejecución sin root

- **WHEN** el escáner corre como usuario normal y no puede leer el `authorized_keys` de otro usuario
- **THEN** la revisión de SSH se marca como incompleta e indica el permiso que faltó

#### Scenario: Windows sin administrador

- **WHEN** el escáner corre en Windows como usuario estándar y no puede leer el registro de seguridad
- **THEN** servicios, software y puertos se conservan
- **AND** la revisión de SSH se marca como incompleta con la fuente que faltó

### Requirement: Registro 4624 compatible con Windows 11

El sistema SHALL leer el registro de eventos de seguridad 4624 con un formato
soportado por Windows 11 (`xml`), sin depender de `json`; si el registro no está
disponible o el formato falla, SHALL marcar la revisión SSH incompleta con aviso
y SHALL NOT reportar usuarios inactivos.

#### Scenario: Evento 4624 leído en Windows 11

- **WHEN** el registro entrega eventos 4624 en XML con un último acceso de hace más de dos años
- **THEN** se reporta el hallazgo con la fuente `security-log-4624`

#### Scenario: Administrador con auditoría disponible

- **WHEN** el escáner se ejecuta elevado y el registro XML responde
- **THEN** la revisión SSH de usuarios inactivos queda completa y sin aviso de incompletitud

#### Scenario: Formato rechazado o sin permiso

- **WHEN** el lector del registro falla o devuelve un formato inesperado
- **THEN** la revisión SSH se marca incompleta con un aviso accionable
- **AND** el inventario conserva servicios, software y puertos
