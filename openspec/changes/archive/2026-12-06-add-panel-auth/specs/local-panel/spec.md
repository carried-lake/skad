# Spec Delta: local-panel

## MODIFIED Requirements

### Requirement: Panel condicionado por configuración

Las rutas del panel SHALL registrarse solo cuando `PANEL_ENABLED=true`. Con el
panel desactivado, `/` SHALL responder 404 con una página que explique cómo
activarlo, y `/watchlist` y `/cves/{cve_id}` SHALL responder 404. Con el panel
activo, todas las rutas salvo `/login` y el CSS SHALL exigir una sesión
autenticada.

#### Scenario: Panel desactivado

- **WHEN** se pide `/` con `PANEL_ENABLED=false`
- **THEN** la respuesta es 404 con el texto que indica poner
  `PANEL_ENABLED=true`
- **AND** `/watchlist` y `/cves/CVE-2024-1` responden 404

#### Scenario: Panel activo en loopback

- **WHEN** `PANEL_ENABLED=true`, `API_KEY` está configurada y
  `SERVER_BIND=127.0.0.1`
- **THEN** `/` sin sesión responde 303 a `/login`
- **AND** con sesión válida `/` responde 200 con el panel
- **AND** los endpoints de `/api/*` y `/health` siguen respondiendo igual
