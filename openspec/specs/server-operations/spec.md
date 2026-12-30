# server-operations Specification

## Purpose

Operación del servidor `skad-server` como servicio systemd detrás de proxy
HTTPS, con backup verificado de Postgres y una guía de despliegue reproducible.

## Requirements

### Requirement: Servicio systemd del servidor

El repositorio SHALL incluir `deploy/systemd/skad-server.service` que ejecute
`/usr/local/bin/skad-server run` con un usuario no root, cargue
`/etc/skad/server.env` con `EnvironmentFile`, escriba logs en
`/var/log/skad` y reinicie el proceso ante falla con `Restart=on-failure`.
La unidad SHALL aplicar endurecimiento básico (`NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp`) sin exigir
privilegios extra para escribir logs.

#### Scenario: Unidad válida y operativa

- **WHEN** se valida `deploy/systemd/skad-server.service` con
  `systemd-analyze verify` o se revisa su contenido en un test del repo
- **THEN** declara `ExecStart=/usr/local/bin/skad-server run`, `User`, `Group`,
  `EnvironmentFile`, `Environment=LOG_DIR=/var/log/skad`, `Restart=on-failure`,
  `StateDirectory` o `LogsDirectory` y las directivas de endurecimiento
- **AND** no contiene credenciales ni `DATABASE_URL`/`API_KEY` embebidas

#### Scenario: Arranque y reinicio documentados

- **WHEN** se siguen los pasos de `docs/despliegue.md` en un host Linux con la
  unidad instalada
- **THEN** `systemctl enable --now skad-server` arranca el servicio
- **AND** `journalctl -u skad-server` muestra los logs JSON del servidor
- **AND** `curl http://127.0.0.1:8080/health` responde 200

### Requirement: Despliegue detrás de proxy HTTPS

El repositorio SHALL incluir una configuración de referencia
`deploy/caddy/Caddyfile` y una guía en `docs/despliegue.md` para exponer el
panel con TLS terminado en el proxy, `SERVER_BIND=127.0.0.1`,
`PANEL_ENABLED=true` y `PANEL_COOKIE_SECURE=true`. La documentación SHALL
advertir que `/metrics` exige Bearer y que el rate limit por IP ve la IP del
proxy si este no reescribe el origen.

#### Scenario: Proxy delante del panel

- **WHEN** Caddy usa la configuración de referencia con un dominio propio y
  reenvía a `127.0.0.1:8080`
- **THEN** el panel responde solo por HTTPS con la cookie `Secure`
- **AND** el servidor no escucha en interfaces públicas
- **AND** la guía explica cómo bloquear `/metrics` en el proxy si no se va a
  scrapear

#### Scenario: Panel alcanzado por HTTP directo

- **WHEN** se intenta acceder al panel por HTTP plano al puerto público del
  proxy
- **THEN** la configuración de referencia redirige a HTTPS
- **AND** el documento indica no exponer `SERVER_BIND` fuera de loopback sin TLS

### Requirement: Backup verificado de Postgres

`scripts/backup-db.sh` SHALL exigir `DATABASE_URL` y usar `pg_dump` en formato
custom hacia un temporal en `BACKUP_DIR` (default `./backups`). Antes de
publicarlo SHALL verificarlo con `pg_restore --list`, darle permisos `0600` y
renombrarlo atómicamente a `skad-<UTC YYYYMMDDTHHMMSSZ>.dump`. Ante fallo SHALL
borrar el temporal, conservar backups previos y salir distinto de cero, sin
imprimir `DATABASE_URL` ni contraseñas.

#### Scenario: Backup exitoso

- **WHEN** se ejecuta `scripts/backup-db.sh` con `DATABASE_URL` válida y un
  `BACKUP_DIR` vacío
- **THEN** existe un archivo `skad-<UTC>.dump` con permisos `0600`
- **AND** `pg_restore --list` sobre ese archivo lista las tablas del esquema
- **AND** no quedan archivos `.partial` en `BACKUP_DIR`

#### Scenario: Verificación fallida no publica dump

- **WHEN** `pg_dump` genera un archivo corrupto o `pg_restore --list` falla
- **THEN** el script borra el temporal y sale con código distinto de cero
- **AND** los backups previos permanecen intactos

#### Scenario: Credenciales fuera de la salida

- **WHEN** el script falla porque `DATABASE_URL` no responde o es inválida
- **THEN** la salida de error no contiene la contraseña ni la cadena de conexión
- **AND** el código de salida es distinto de cero

### Requirement: Retención de backups

`scripts/backup-db.sh` SHALL aceptar `BACKUP_RETENTION_DAYS` (default 7, entero
positivo) y, solo después de publicar un backup exitoso, borrar los archivos
`skad-*.dump` de `BACKUP_DIR` con antigüedad mayor a esa retención sin tocar
otros archivos ni backups recientes.

#### Scenario: Retención de backups

- **WHEN** existen dumps `skad-*.dump` con fecha anterior a
  `BACKUP_RETENTION_DAYS` y un backup nuevo termina bien
- **THEN** los dumps vencidos se eliminan
- **AND** los dumps dentro de la retención se conservan

### Requirement: Restore documentado y probado

`docs/despliegue.md` SHALL documentar el restore de un dump con `pg_restore`
hacia una base vacía y la verificación posterior con `/health` y conteos de
tablas. El procedimiento SHALL haberse ejecutado en un Postgres descartable
antes de cerrar el change.

#### Scenario: Restore completo

- **WHEN** se aplica un dump generado por `scripts/backup-db.sh` sobre una base
  nueva con `pg_restore --no-owner --no-privileges`
- **THEN** el esquema y los datos de `cves`, `watchlist_items` y `scans`
  coinciden con el origen
- **AND** `/health` responde 200 contra la base restaurada

### Requirement: Guía de despliegue reproducible

`README.md` SHALL enlazar `docs/despliegue.md` y la guía SHALL cubrir en orden:
requisitos, instalación de binarios y migraciones, usuario y unit systemd,
variables del panel, proxy HTTPS, backup/restore y métricas. Un operador SHALL
poder seguirla sin leer el código fuente.

#### Scenario: Ruta completa en la documentación

- **WHEN** se revisa `docs/despliegue.md`
- **THEN** incluye los comandos para instalar, migrar, configurar la unit,
  habilitar el proxy, programar el backup y configurar el scrape de `/metrics`
- **AND** cada archivo referenciado (`deploy/systemd/skad-server.service`,
  `deploy/caddy/Caddyfile`, `scripts/backup-db.sh`) existe en el repositorio
