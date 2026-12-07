# Spec Delta: release-packaging

## Purpose

Entregar el escáner y el servidor como binarios autocontenidos por plataforma,
publicados desde un tag, con checksums y sin exigir Go, bash ni el repositorio en
la máquina destino.

## ADDED Requirements

### Requirement: Binario autocontenido

El escáner SHALL publicarse como un binario `skad` que SHALL NOT requerir Go,
bash, Python ni archivos del repositorio para ejecutarse. El mapping curado
SHALL ir embebido y el historial local SHALL resolverse en el directorio de
datos del sistema (`$XDG_DATA_HOME` o `~/.local/share` en Linux,
`%LOCALAPPDATA%` en Windows). El servidor SHALL publicarse como `skad-server` y
SHALL seguir exigiendo `DATABASE_URL` con Postgres.

#### Scenario: Ejecución fuera del repo

- **WHEN** se copia `skad` a un directorio vacío y se ejecuta
  `skad inventory --json`
- **THEN** el comando termina correctamente sin `demo/` en el directorio actual
- **AND** los productos se resuelven con el mapping embebido

#### Scenario: Máquina sin Go

- **WHEN** se ejecuta `skad --version` en un host sin Go en el `PATH`
- **THEN** imprime la versión y no invoca herramientas externas

#### Scenario: Historial en el directorio de datos

- **WHEN** se ejecuta `skad inventory --json` sin `--db`
- **THEN** el escaneo se guarda en el directorio de datos del sistema

### Requirement: Artefactos por plataforma

La matriz de release SHALL compilar con `CGO_ENABLED=0` para linux/amd64,
linux/arm64 y windows/amd64. Cada target SHALL producir `skad` y `skad-server`,
con extensión `.exe` en Windows, y SHALL empaquetarse como `.tar.gz` en Linux y
`.zip` en Windows con nombre `skad_<version>_<os>_<arch>`. El paquete SHALL
incluir el `README.md`.

#### Scenario: Matriz completa

- **WHEN** se construye el release de una versión
- **THEN** existen los tres paquetes
- **AND** cada uno contiene el escáner y el servidor
- **AND** los de Windows usan `.exe`

#### Scenario: Sin CGO

- **WHEN** se inspecciona el build de cualquier target
- **THEN** se compiló con `CGO_ENABLED=0`

#### Scenario: Metadata de versión

- **WHEN** el build proviene del tag `v0.0.1`
- **THEN** `skad --version` informa `0.0.1`
- **AND** un build sin tag informa `dev`

### Requirement: Publicación por tag con checksums

El CI SHALL ejecutar la matriz solo con tags `vX.Y.Z` y SHALL publicar
`SHA256SUMS` junto a los paquetes. Los artefactos SHALL quedar retenidos como
artifacts del pipeline y SHALL NOT publicarse en cada MR ni en cada push a la
rama principal.

#### Scenario: Push a main

- **WHEN** un merge llega a `main` sin tag
- **THEN** el job de release no se ejecuta

#### Scenario: Tag de versión

- **WHEN** se empuja el tag `v0.0.1`
- **THEN** el job compila la matriz, empaqueta y publica `SHA256SUMS`

#### Scenario: Verificación de descarga

- **WHEN** se descarga un paquete y `SHA256SUMS`
- **THEN** `sha256sum -c` valida el archivo

### Requirement: Windows experimental

El release SHALL marcar los paquetes de Windows como experimentales hasta que
exista la aceptación manual en hardware real (C10). La documentación SHALL
indicar esa condición y los requisitos de `PATH` para invocar `skad.exe`.

#### Scenario: Aviso en la documentación

- **WHEN** se lee la sección de instalación para Windows
- **THEN** dice explícitamente que el soporte es experimental
- **AND** explica cómo ejecutar `skad.exe` sin instalador

#### Scenario: Linux no bloqueado

- **WHEN** Windows sigue experimental
- **THEN** los paquetes linux/amd64 y linux/arm64 se publican igual
