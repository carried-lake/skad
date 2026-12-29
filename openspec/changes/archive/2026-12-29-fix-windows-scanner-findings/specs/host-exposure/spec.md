# Spec Delta

## ADDED Requirements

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
