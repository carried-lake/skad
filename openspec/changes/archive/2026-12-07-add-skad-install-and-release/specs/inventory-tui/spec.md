# Spec Delta: inventory-tui

## Purpose

Renombrar a `skad` el ejecutable de la TUI en los requisitos que lo nombran,
sin cambiar su comportamiento.

## MODIFIED Requirements

### Requirement: Consistencia y diagnóstico

La TUI y el comando `inventory --json` SHALL mostrar los mismos hallazgos,
prioridades, totales y fechas de fuentes. En modo TUI los logs SHALL escribirse
en un archivo y no contaminar stdout.

#### Scenario: TUI y JSON coinciden

- **WHEN** se comparan `skad --fixtures` e `inventory --fixtures --json`
- **THEN** ambos muestran los mismos hallazgos en "Actuar ahora" y "Revisar después" y los mismos totales

#### Scenario: Logs fuera de stdout

- **WHEN** se arranca la TUI con `--fixtures`
- **THEN** stdout no recibe logs y `logs/tui.log` registra la preparación y la finalización

### Requirement: Filtro de severidad configurable

La TUI SHALL filtrar por un nivel mínimo de severidad configurable, con ALTA
por defecto: CRÍTICA, ALTA, MEDIA, BAJA y TODAS. El nivel SHALL configurarse
con `--min-severity=<nivel>` en `skad` e `inventory` o con `TUI_MIN_SEVERITY`,
y el flag SHALL ganar. Un valor inválido SHALL impedir el arranque con un
mensaje que nombre el flag o la variable. El nivel activo SHALL verse en la
cabecera, la tecla `s` SHALL rotarlo en caliente y el footer y la ayuda SHALL
documentarla.

#### Scenario: Arranque sin configuración

- **WHEN** se arranca la TUI sin flag ni variable
- **THEN** la cabecera muestra "severidad ≥ ALTA"
- **AND** solo se listan los hallazgos ALTA o CRÍTICA, salvo las excepciones

#### Scenario: Umbral por flag

- **WHEN** se arranca con `--min-severity=media`
- **THEN** aparecen también los hallazgos MEDIA
- **AND** la cabecera lo indica

#### Scenario: Valor inválido

- **WHEN** se arranca con `--min-severity=urgente`
- **THEN** la TUI no arranca
- **AND** el error nombra el flag `--min-severity` y los valores válidos

#### Scenario: Rotación en caliente

- **WHEN** se pulsa `s`
- **THEN** el nivel rota de CRÍTICA a ALTA, MEDIA, BAJA, TODAS y de vuelta a CRÍTICA
- **AND** la cabecera y la línea de ocultos se recalculan
