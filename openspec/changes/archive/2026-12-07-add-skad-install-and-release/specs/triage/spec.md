# Spec Delta: triage

## Purpose

Renombrar a `skad` el ejecutable del comando de triage, sin cambiar su
comportamiento.

## MODIFIED Requirements

### Requirement: Comando de triage

`skad triage` SHALL listar los estados guardados y SHALL permitir cambiarlos con
`--set <key> --state <estado>` y una nota opcional con `--note`. El listado
SHALL aceptar `--json` para automatización. Un estado inválido o una clave
vacía SHALL salir con código 2 sin tocar la base.

#### Scenario: Listar

- **WHEN** se ejecuta `skad triage`
- **THEN** muestra clave, estado, nota y fecha de cada hallazgo clasificado

#### Scenario: Cambiar estado

- **WHEN** se ejecuta `skad triage --set cve:apache2:CVE-2026-0001 --state mitigado
  --note "parche pendiente"`
- **THEN** el siguiente listado muestra ese estado y nota

#### Scenario: Listado JSON

- **WHEN** se ejecuta `skad triage --json`
- **THEN** imprime un arreglo JSON válido, vacío si no hay filas
