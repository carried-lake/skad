# Graph Report - skad  (2026-12-24)

## Corpus Check
- Large corpus: 660 files · ~600,611 words. Semantic extraction will be expensive (many Claude tokens). Consider running on a subfolder.

## Summary
- 4684 nodes · 16418 edges · 306 communities (190 shown, 116 thin omitted)
- Extraction: 86% EXTRACTED · 14% INFERRED · 0% AMBIGUOUS · INFERRED: 2263 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- Inventario y utilidades Go
- Pruebas de inventario SSH
- Tests del panel web
- Almacenamiento y contexto
- Autenticación de agentes
- Enriquecimiento CVE y EPSS
- Handlers del panel
- Voz de noticias
- Descubrimiento de paquetes Linux
- Interacción TUI
- Servidor principal
- Modelo TUI principal
- Sincronización de CVEs
- HTTP y CSRF del panel
- Planes de remediación
- Mascota Ping
- Contexto y tests TUI
- Almacén del panel (fakes)
- Watchlist TUI
- Carga de bundles
- Descubrimiento Windows
- Autenticación del panel
- Tipos NVD
- Especificaciones Windows y push
- Detalle CVE en TUI
- Carga nativa Windows
- Cadena de fuentes CVE
- Ingesta de escaneos
- Decisiones de arquitectura
- Sincronización CNA
- Arranque del servidor
- Watchlist
- Informe UX de la TUI
- Mapeo de servicios Windows
- Descubrimiento por distribución
- Contratos de API y push
- Encuesta de onboarding
- Fuentes HN y NVD
- Paginación de API
- Cálculo de prioridad
- Fuente OSV
- Tests de almacén PostgreSQL
- Cliente HTTP con caché
- Comparación de escaneos
- Revisión de inventario
- Panel de máquinas
- Contexto externo TUI
- Diseño de voz
- Diseño de agente y watchlist
- Fuente Arch Linux
- Panel de máquinas y triage
- Decodificación de inventario
- Registros y fusión de datos
- Guía de remediación
- Onboarding watchlist TUI
- Autenticación de escaneos
- Decodificación CVE5
- Detección de entorno runtime
- Resolución CVE backfill
- Estado de triage
- alerts
- syncCategoria
- decode.go
- news_test.go
- Capacidad panel-auth F4
- Detección de familia
- KeyUser
- parseWatchOptions
- Cache
- loader_test.go
- net/http.Client
- config_test.go
- AffectedProduct
- Layout priorizado estable UX-01
- Chain
- Client
- time.Duration
- detect.go
- config.go
- BuildCatalog
- io.Writer
- Local Deterministic Remediation Planner
- runTUI
- config.go
- AccessLog
- parse.go
- Diseño del panel local
- Message
- watchCommand
- Store
- alert.go
- Store
- Resolve
- NewStore
- footerItems
- Ingesta de escaneos autenticada
- inventory-tui Specification
- sync.Mutex
- postgres.go
- Design static ping route
- cve-sources Specification
- Hallazgos enriquecidos y exposición
- Service
- 000005_watchlist_panel.up.sql
- Flujo de cambio de
- NewWebhook
- inventoryCommand
- main
- native.go
- readFixture
- fixtureOptions
- RunCycle
- Mascota Ping en la
- Track C Escáner local
- API HTTP de skad
- Servidor y API HTTP
- Login y sesión del
- DefaultPath
- Especificación local-panel rutas páginas
- Progreso de carga y
- continuous-watch Specification
- NewSyslog
- Distribuciones soportadas por el
- Diseño del panel local
- vercmp.go
- Emit
- Add Local Inventory TUI
- Propuesta demo de inventario
- Separación de paquetes C8
- Flujo del ciclo
- local-panel Specification
- Skill openspec-apply-change
- StoreFromFindings
- POST /api/scans ingesta de
- Ingestión de escaneos POST
- Template layout del panel
- parseSecurityLog4624
- ServeHTTP
- Wrap
- Especificación cve-news consulta cruce
- Severidad de CVE en
- cve-context Specification
- watchlist-matching Specification
- triage_test.go
- Sync de CVEs y
- readPackages
- Release
- Historial y diff en
- Ingest
- Client
- Env
- SummaryEvent
- Guía de CVEs según
- Contrato observable de la
- Especificación local-inventory ámbito de
- Requisito ayuda completa
- Estado de CVE consistente
- panel-auth Specification
- skad escáner local de
- Ping al día logotipo
- textoConteoHallazgos
- construirHallazgosVista
- 000006_scan_ingestion.up.sql
- 000008_agent_push.up.sql
- remediation.Env extendido y Plan.Context
- Seguimiento de CVEs por
- Design defaultPath con fallback
- siem-delivery Specification
- gen-demo-catalog.sh
- seed.sql
- Run
- Matching explicable exact vendor
- 000002_categorias.up.sql
- 000003_cves_indexes.up.sql
- 000004_cursor_indexes.down.sql
- 000004_cursor_indexes.up.sql
- public.findings
- Entorno de ejecución host
- Índices y subquery correlacionada
- Lectura de paquetes Arch
- Detección de familia spec
- Observabilidad de la familia
- Outbox y dedupe por
- fakeSources
- Query
- Ping escaneando icon
- Plantilla de detalle de
- public.cve_source_attempts
- 000012_panel_findings_triage_seen.up.sql
- Aceptación manual C10 en
- Propuesta panel local de
- Paquete internal/watchlist
- Catálogo según familia spec
- Modo watch con ciclos
- Descarte seguro de la
- Ping en alerta SVG
- Ping Mascot
- Ping al día SVG
- Mascota SVG por estado
- candidateMatchesService
- 000001_init.up.sql
- idx_findings_cve_lower_host_scan
- Una opinión por fuente
- Modos de coincidencia explicables
- Normalización de etiquetas vendor
- Seed mínimo reproducible
- Webhook y syslog
- Decisión relevantes incluye servicios
- Decisión títulos como constantes
- Comando /opsx-verify
- Ping tranquilo concepto de
- C2PA Provenance Manifest
- Ping Tranquilo Calm Ping
- Migración Postgres 000007_cve_sources
- Límites por fuente y
- Configuración CVE_SOURCE_ con defaults
- Respaldo best-effort de listado
- Backfill de CVEs anteriores
- pingCaption y pantalla de
- CVSS con prioridad v3.1/v4.0/v3.0/v2
- Upsert por lote con
- Auth configuración antes que
- Severidad normalizada en escritura
- Una fila por CVE
- Fixtures deterministas
- Mapping con nombres Arch
- Selection selector de distro
- Modificación de local-inventory
- Descubrimiento nativo Arch pacman
- Apagado ordenado
- Configuración y prioridad de
- Episodios dedupe y recuperación
- Triage visible en la
- Requisito Accesos SSH sin
- Verificaciones de archivado OpenSpec
- Track B Calidad y
- Isotipo de marca skad
- Logs de API y
- Historial P1 base operativa
- Ping en alerta icono
- Listado de CVEs de
- Sección de frescura de
- Tabla de hallazgos del
- Tabla de tecnologías detectadas
- Página no encontrada del
- Tabla de CVEs que
- Formulario de sincronización del
- Change add-cve-source-fallback-chain
- Cruce contra el catálogo
- Declaración de límites de
- Change add-deterministic-news-voice
- Enriquecimiento CNA y backfill
- Change add-environment-aware-remediation
- Errores navegación y accesibilidad
- Estados de degradación
- Estilo y accesibilidad
- Close P0 API Correctness
- Requisito Apagado ordenado
- Derivación y validación de
- Plan de tareas F2
- Carga el catálogo desde
- Plan de tareas add-arch-support
- C8 watch continuo y
- Comando de triage
- Persistencia local del triage
- Plan de tareas C8
- Autenticación del panel local
- Metadatos del change add-scan-ingestion
- Metadatos del change add-windows-scanner
- Design Engram project skad
- Design GitLab rename and
- Design systemd paths with
- Requisito contexto externo por
- Requisito filtro de severidad
- github.com/fabian/skad

## God Nodes (most connected - your core abstractions)
1. `Model` - 242 edges
2. `renderASCII()` - 115 edges
3. `nuevoPanelTest()` - 93 edges
4. `Candidate` - 69 edges
5. `updateKey()` - 69 edges
6. `priorityTestModel()` - 59 edges
7. `testModel()` - 56 edges
8. `Record` - 52 edges
9. `Bundle` - 46 edges
10. `CVE` - 44 edges

## Surprising Connections (you probably didn't know these)
- `Skill cambio-negocio` --semantically_similar_to--> `Flujo de cambio de negocio`  [INFERRED] [semantically similar]
  .opencode/skills/cambio-negocio/SKILL.md → AGENTS.md
- `Vista Panel del mockup` --semantically_similar_to--> `Diseño del panel local de CVEs`  [INFERRED] [semantically similar]
  docs/Rediseño del Panel de CVEs.html → DESIGN.md
- `Validación al arranque` --semantically_similar_to--> `Acceso y seguridad del panel`  [INFERRED] [semantically similar]
  docs/configuracion.md → DESIGN.md
- `Vista Login del mockup` --semantically_similar_to--> `Acceso y seguridad del panel`  [INFERRED] [semantically similar]
  docs/Rediseño del Panel de CVEs.html → DESIGN.md
- `skad-server (API HTTP y panel)` --conceptually_related_to--> `POST /api/scans (ingesta de escaneos)`  [INFERRED]
  README.md → docs/api.md

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **Componentes visuales del logotipo Ping al día** — docs_brand_ping_al_dia_svg_mascota, docs_brand_ping_al_dia_svg_brackets, docs_brand_ping_al_dia_svg_check_mark, docs_brand_ping_al_dia_svg_palette [EXTRACTED 1.00]
- **Ping escaneando icon composition** — internal_handlers_static_ping_ping_escaneando_icon, internal_handlers_static_ping_ping_escaneando_scan_frame, internal_handlers_static_ping_ping_escaneando_mascot_body, internal_handlers_static_ping_ping_escaneando_status_bars [EXTRACTED 1.00]
- **Workflow OpenSpec: comandos y skills** — _opencode_commands_opsx_apply_command, _opencode_commands_opsx_archive_command, _opencode_commands_opsx_explore_command, _opencode_commands_opsx_propose_command, _opencode_commands_opsx_sync_command, _opencode_commands_opsx_update_command, _opencode_commands_opsx_verify_command, _opencode_skills_openspec_apply_change_skill, _opencode_skills_openspec_archive_change_skill, _opencode_skills_openspec_explore_skill, _opencode_skills_openspec_propose_skill, _opencode_skills_openspec_sync_specs_skill, _opencode_skills_openspec_update_change_skill, _opencode_skills_openspec_verify_change_skill [EXTRACTED 1.00]
- **Arquitectura skad: escáner, servidor y panel** — readme_skad, readme_skad_server, roadmap_north_star, roadmap_principios, design_panel_cves, docs_api_api_http [INFERRED 0.85]
- **Panel: seguridad, CSP y render server-side** — design_acceso_seguridad, design_csp_sin_js, design_server_rendered_sin_js, design_tokens_diseno, docs_api_autenticacion, docs_api_tokens_agente [INFERRED 0.80]
- **Flujo de detección, enriquecimiento y priorización del escáner local** — docs_escaner_deteccion_nativa_cves, docs_escaner_fuentes_metadatos, docs_escaner_kev_epss, docs_escaner_csirt_alertas, docs_escaner_prioridad_severidad, docs_escaner_exposicion_sin_cve, docs_escaner_historial_diff [INFERRED 0.85]
- **Panel web: autenticación, vistas y templates** — docs_panel_login_sesion, docs_panel_rate_limit_headers, docs_panel_maquinas, docs_designs_watchlist_panel_acceso_seguridad, internal_handlers_templates_layout_layout, internal_handlers_templates_login_login, internal_handlers_templates_cve_detalle, internal_handlers_templates_delete_confirmar [INFERRED 0.80]
- **Vigilancia continua y entrega de eventos al SIEM** — docs_vigilancia_reglas_aviso, docs_vigilancia_contrato_evento, docs_vigilancia_canales, docs_wazuh_contrato_evento, docs_wazuh_syslog, docs_wazuh_webhook, docs_resumen_vigilancia_siem [INFERRED 0.85]
- **Cadena de respaldo de fuentes de CVE** — openspec_changes_add_cve_source_fallback_chain_design_cvesources, openspec_changes_add_cve_source_fallback_chain_design_cve5decoder, openspec_changes_add_cve_source_fallback_chain_design_nvdenrichment, openspec_changes_add_cve_source_fallback_chain_design_fieldfusion, openspec_changes_add_cve_source_fallback_chain_design_twotiercache, openspec_changes_add_cve_source_fallback_chain_design_euvdexactmatch, openspec_changes_add_cve_source_fallback_chain_design_syncbackup [INFERRED 0.85]
- **Voz determinista por CVE** — openspec_changes_add_deterministic_news_voice_design_vozdomain, openspec_changes_add_deterministic_news_voice_design_structuredfreshness, openspec_changes_add_deterministic_news_voice_design_tuivoz, openspec_changes_add_deterministic_news_voice_design_noticiasvozapi [INFERRED 0.85]
- **Remediación consciente del entorno** — openspec_changes_add_environment_aware_remediation_design_runtimeenv, openspec_changes_add_environment_aware_remediation_design_remediationenv, openspec_changes_add_environment_aware_remediation_design_containertarget, openspec_changes_add_environment_aware_remediation_design_plantillasentorno, openspec_changes_add_environment_aware_remediation_design_etiquetaentorno [INFERRED 0.85]
- **Remediación y triage conscientes del entorno de ejecución** — openspec_changes_add_environment_aware_remediation_specs_distro_discovery_spec_entorno_ejecucion, openspec_changes_add_environment_aware_remediation_specs_inventory_tui_spec_etiqueta_entorno_triage, openspec_changes_add_environment_aware_remediation_specs_inventory_tui_spec_solucion_coherente_entorno, openspec_changes_add_environment_aware_remediation_specs_remediation_spec_guia_cves_familia, openspec_changes_add_environment_aware_remediation_specs_remediation_spec_pasos_exposicion, openspec_changes_add_environment_aware_remediation_specs_remediation_spec_contexto_entorno_plan [INFERRED 0.85]
- **Flujo de vista de máquinas con contrato v2 y metadatos de SO** — openspec_changes_add_panel_machines_view_design_rutas_maquinas, openspec_changes_add_panel_machines_view_design_contrato_v2_so, openspec_changes_add_panel_machines_view_design_migracion_000010, openspec_changes_add_panel_machines_view_design_push_servicios_no_internos, openspec_changes_add_panel_machines_view_specs_scan_push_payload_v2, openspec_changes_add_panel_machines_view_specs_panel_machines_detalle_maquina [INFERRED 0.85]
- **Flujo de hallazgos v3 desde el push hasta la vista de máquinas** — openspec_changes_add_scan_findings_contract_v3_specs_scan_push_payload_v3, openspec_changes_add_scan_findings_contract_v3_specs_scan_ingestion_validacion_hallazgos, openspec_changes_add_scan_findings_contract_v3_specs_scan_ingestion_persistencia_hallazgos, openspec_changes_add_scan_findings_contract_v3_specs_scan_ingestion_consulta_hallazgos, openspec_changes_add_scan_findings_contract_v3_specs_local_panel_hallazgos_v3 [INFERRED 0.85]
- **Flujo de encuesta de inicio y watchlist local** — openspec_changes_add_tui_watchlist_onboarding_tabs_proposal_encuesta_inicio, openspec_changes_add_tui_watchlist_onboarding_tabs_design_encuesta_overlay, openspec_changes_add_tui_watchlist_onboarding_tabs_local_watchlist_encuesta_inicio, openspec_changes_add_tui_watchlist_onboarding_tabs_proposal_watchlist_local, openspec_changes_add_tui_watchlist_onboarding_tabs_local_watchlist_persistencia_local [EXTRACTED 1.00]
- **Pipeline de enriquecimiento CPE y upsert transaccional** — openspec_changes_archive_2026_12_03_add_cve_enrichment_design_parser_cpe, openspec_changes_archive_2026_12_03_add_cve_enrichment_design_upsert_lotes, openspec_changes_archive_2026_12_03_add_cve_enrichment_design_backfill_handler, openspec_changes_archive_2026_12_03_add_cve_enrichment_spec_persistencia_transaccional [EXTRACTED 1.00]
- **Barra de pestañas y pestaña Agente en trabajo** — openspec_changes_add_tui_watchlist_onboarding_tabs_proposal_barra_pestanas, openspec_changes_add_tui_watchlist_onboarding_tabs_proposal_pestana_tecnologias, openspec_changes_add_tui_watchlist_onboarding_tabs_proposal_pestana_agente, openspec_changes_add_tui_watchlist_onboarding_tabs_inventory_tui_layout_inventario, openspec_changes_add_tui_watchlist_onboarding_tabs_inventory_tui_pestana_agente [EXTRACTED 1.00]
- **Decisiones de correctitud P0 de la API** — openspec_changes_archive_2026_12_03_close_p0_api_correctness_design_cursor_nulls, openspec_changes_archive_2026_12_03_close_p0_api_correctness_design_fechas_puntero, openspec_changes_archive_2026_12_03_close_p0_api_correctness_design_lotes_failfast, openspec_changes_archive_2026_12_03_close_p0_api_correctness_design_trylock_409, openspec_changes_archive_2026_12_03_close_p0_api_correctness_design_auth_orden, openspec_changes_archive_2026_12_03_close_p0_api_correctness_design_parsefecha, openspec_changes_archive_2026_12_03_close_p0_api_correctness_design_severidad_normalizada, openspec_changes_archive_2026_12_03_close_p0_api_correctness_design_indices_cursor [EXTRACTED 1.00]
- **Flujo de alertas CSIRT hasta inventario y TUI** — openspec_changes_archive_2026_12_04_add_csirt_cve_news_design_fuente_api_v1, openspec_changes_archive_2026_12_04_add_csirt_cve_news_design_rate_limit, openspec_changes_archive_2026_12_04_add_csirt_cve_news_design_cache_diaria, openspec_changes_archive_2026_12_04_add_csirt_cve_news_design_cruce_modelo, openspec_changes_archive_2026_12_04_add_csirt_cve_news_design_contrato_json, openspec_changes_archive_2026_12_04_add_csirt_cve_news_design_tui_cl [EXTRACTED 1.00]
- **Decisiones técnicas del panel local** — openspec_changes_archive_2026_12_04_add_local_panel_design_montaje_rutas, openspec_changes_archive_2026_12_04_add_local_panel_design_separacion_panelstore, openspec_changes_archive_2026_12_04_add_local_panel_design_filtros_orden, openspec_changes_archive_2026_12_04_add_local_panel_design_paginacion_cursor_opaco, openspec_changes_archive_2026_12_04_add_local_panel_design_templates_embed, openspec_changes_archive_2026_12_04_add_local_panel_design_frescura_sync_runs, openspec_changes_archive_2026_12_04_add_local_panel_design_config_panel [EXTRACTED 1.00]
- **Motor de watchlist y matching F2** — openspec_changes_archive_2026_12_04_add_watchlist_matching_proposal_internal_watchlist, openspec_changes_archive_2026_12_04_add_watchlist_matching_design_modo_derivado, openspec_changes_archive_2026_12_04_add_watchlist_matching_design_una_fila_por_cve_jsonb_agg, openspec_changes_archive_2026_12_04_add_watchlist_matching_specs_watchlist_matching_spec_normalizacion_de_etiquetas_vendor_product_y_aliases, openspec_changes_archive_2026_12_04_add_watchlist_matching_specs_watchlist_matching_spec_modos_de_coincidencia_explicables, openspec_changes_archive_2026_12_04_add_watchlist_matching_specs_watchlist_matching_spec_consulta_agrupada_por_cve [INFERRED 0.90]
- **Detección de familia y backend pacman** — openspec_changes_archive_2026_12_06_add_arch_support_design_packagebackend, openspec_changes_archive_2026_12_06_add_arch_support_design_selection, openspec_changes_archive_2026_12_06_add_arch_support_design_deteccion_de_la_familia, openspec_changes_archive_2026_12_06_add_arch_support_design_backend_arch_con_pacman, openspec_changes_archive_2026_12_06_add_arch_support_specs_distro_discovery_spec_deteccion_de_familia, openspec_changes_archive_2026_12_06_add_arch_support_specs_distro_discovery_spec_lectura_de_paquetes_arch, openspec_changes_archive_2026_12_06_add_arch_support_specs_distro_discovery_spec_duenos_de_rutas_arch [INFERRED 0.90]
- **Entrega SIEM con outbox y dedupe** — openspec_changes_archive_2026_12_06_add_continuous_watch_design_outbox_en_sqlite, openspec_changes_archive_2026_12_06_add_continuous_watch_design_contrato_del_evento, openspec_changes_archive_2026_12_06_add_continuous_watch_design_webhook_y_syslog, openspec_changes_archive_2026_12_06_add_continuous_watch_specs_siem_delivery_spec_outbox_y_dedupe_por_canal, openspec_changes_archive_2026_12_06_add_continuous_watch_specs_siem_delivery_spec_campos_comunes_del_evento, openspec_changes_archive_2026_12_06_add_continuous_watch_specs_siem_delivery_spec_entrega_por_webhook, openspec_changes_archive_2026_12_06_add_continuous_watch_specs_siem_delivery_spec_entrega_por_syslog [INFERRED 0.90]
- **Flujo de autenticación y protección del panel** — openspec_changes_archive_2026_12_06_add_panel_auth_proposal_login_api_key, openspec_changes_archive_2026_12_06_add_panel_auth_proposal_session_cookie, openspec_changes_archive_2026_12_06_add_panel_auth_proposal_csrf_session, openspec_changes_archive_2026_12_06_add_panel_auth_specs_panel_auth_spec_req_login, openspec_changes_archive_2026_12_06_add_panel_auth_specs_panel_auth_spec_req_session, openspec_changes_archive_2026_12_06_add_panel_auth_specs_panel_auth_spec_req_csrf [EXTRACTED 1.00]
- **Flujo de ingesta de escaneos con reemplazo atómico** — openspec_changes_archive_2026_12_06_add_scan_ingestion_proposal_endpoint_api_scans, openspec_changes_archive_2026_12_06_add_scan_ingestion_specs_scan_ingestion_spec_req_atomic_replace, openspec_changes_archive_2026_12_06_add_scan_ingestion_design_advisory_lock, openspec_changes_archive_2026_12_06_add_scan_ingestion_proposal_atomic_replace, openspec_changes_archive_2026_12_06_add_scan_ingestion_design_migration_000006 [EXTRACTED 1.00]
- **Flujo de descubrimiento y detección nativa en Windows** — openspec_changes_archive_2026_12_06_add_windows_scanner_proposal_native_collectors, openspec_changes_archive_2026_12_06_add_windows_scanner_proposal_msrc_source, openspec_changes_archive_2026_12_06_add_windows_scanner_design_msrc_cache_ttl, openspec_changes_archive_2026_12_06_add_windows_scanner_design_build_compare, openspec_changes_archive_2026_12_06_add_windows_scanner_specs_vuln_detection_spec_req_msrc_detection [EXTRACTED 1.00]
- **Flujo de detección nativa: OSV, Arch tracker, vercmp y caché** — openspec_changes_archive_2026_12_06_remove_trivy_native_detection_design_osv_dev, openspec_changes_archive_2026_12_06_remove_trivy_native_detection_design_arch_security_tracker, openspec_changes_archive_2026_12_06_remove_trivy_native_detection_design_vercmp, openspec_changes_archive_2026_12_06_remove_trivy_native_detection_design_source_cache, openspec_changes_archive_2026_12_06_remove_trivy_native_detection_specs_vuln_detection_spec_native_detection, openspec_changes_archive_2026_12_06_remove_trivy_native_detection_specs_distro_discovery_spec_family_source [INFERRED 0.85]
- **Panel Contexto CVE: loader, HN Algolia, referencias NVD y caché** — openspec_changes_archive_2026_12_07_add_cve_context_panel_design_cvecontext_loader, openspec_changes_archive_2026_12_07_add_cve_context_panel_design_algolia_hn_search, openspec_changes_archive_2026_12_07_add_cve_context_panel_design_nvd_references, openspec_changes_archive_2026_12_07_add_cve_context_panel_design_context_cache, openspec_changes_archive_2026_12_07_add_cve_context_panel_design_two_panel_layout, openspec_changes_archive_2026_12_07_add_cve_context_panel_specs_inventory_tui_spec_external_context [INFERRED 0.85]
- **Entrega skad: binario único, mapping embebido y release por tag** — openspec_changes_archive_2026_12_07_add_skad_install_and_release_proposal_single_skad, openspec_changes_archive_2026_12_07_add_skad_install_and_release_design_release_matrix, openspec_changes_archive_2026_12_07_add_skad_install_and_release_design_embedded_mapping, openspec_changes_archive_2026_12_07_add_skad_install_and_release_specs_release_packaging_spec_self_contained_binary, openspec_changes_archive_2026_12_07_add_skad_install_and_release_specs_release_packaging_spec_platform_artifacts, openspec_changes_archive_2026_12_07_add_skad_install_and_release_specs_release_packaging_spec_tag_checksums [INFERRED 0.85]
- **TUI remediation guidance flow** — openspec_changes_archive_2026_12_07_add_tui_remediation_guidance_proposal_remediation_planner, openspec_changes_archive_2026_12_07_add_tui_remediation_guidance_proposal_solution_panel, openspec_changes_archive_2026_12_07_add_tui_remediation_guidance_proposal_detail_scroll, openspec_changes_archive_2026_12_07_add_tui_remediation_guidance_tasks_remediation_for, openspec_changes_archive_2026_12_07_add_tui_remediation_guidance_specs_remediation_spec_plan [EXTRACTED 1.00]
- **Agent scan push flow** — openspec_changes_archive_2026_12_15_add_agent_scan_push_proposal_scanpush_client, openspec_changes_archive_2026_12_15_add_agent_scan_push_proposal_agent_identity, openspec_changes_archive_2026_12_15_add_agent_scan_push_proposal_contract_v2, openspec_changes_archive_2026_12_15_add_agent_scan_push_proposal_agent_tokens, openspec_changes_archive_2026_12_15_add_agent_scan_push_proposal_soft_delete [EXTRACTED 1.00]
- **Ping web mascot integration** — openspec_changes_archive_2026_12_17_add_ping_mascot_web_proposal_ping_svgs, openspec_changes_archive_2026_12_17_add_ping_mascot_web_proposal_embed_assets, openspec_changes_archive_2026_12_17_add_ping_mascot_web_design_static_allowlist, openspec_changes_archive_2026_12_17_add_ping_mascot_web_design_csp_img_src, openspec_changes_archive_2026_12_17_add_ping_mascot_web_design_mood_model [EXTRACTED 1.00]
- **Flujo de snapshot enriquecido hacia el panel de máquinas** — openspec_changes_archive_2026_12_23_add_panel_exposure_triage_last_seen_proposal_snapshot_hallazgos_v3, openspec_changes_archive_2026_12_23_add_panel_exposure_triage_last_seen_specs_scan_push_spec_snapshot_hallazgos, openspec_changes_archive_2026_12_23_add_panel_exposure_triage_last_seen_specs_scan_ingestion_spec_hallazgos_cve, openspec_changes_archive_2026_12_23_add_panel_exposure_triage_last_seen_specs_scan_ingestion_spec_hallazgos_exposicion, openspec_changes_archive_2026_12_23_add_panel_exposure_triage_last_seen_specs_local_panel_spec_hallazgos_enriquecidos [INFERRED 0.85]
- **Contacto autenticado y frescura de host** — openspec_changes_archive_2026_12_23_add_panel_exposure_triage_last_seen_design_decision_host_status, openspec_changes_archive_2026_12_23_add_panel_exposure_triage_last_seen_specs_api_contract_spec_ultimo_contacto, openspec_changes_archive_2026_12_23_add_panel_exposure_triage_last_seen_specs_scan_ingestion_spec_host_status, openspec_changes_archive_2026_12_23_add_panel_exposure_triage_last_seen_specs_runtime_config_spec_host_stale_after, openspec_changes_archive_2026_12_23_add_panel_exposure_triage_last_seen_specs_local_panel_spec_hosts_sin_reportar [INFERRED 0.90]
- **Correcciones UX de layout, foco y pie de la TUI** — openspec_changes_fix_tui_ux_findings_proposal_layout_priorizado_estable, openspec_changes_fix_tui_ux_findings_design_decision_layout_65_35, openspec_changes_fix_tui_ux_findings_design_decision_cuatro_paneles, openspec_changes_fix_tui_ux_findings_design_decision_footer_items, openspec_changes_fix_tui_ux_findings_specs_inventory_tui_spec_paneles_proporcionales, openspec_changes_fix_tui_ux_findings_specs_inventory_tui_spec_navegacion_cuatro_paneles, openspec_changes_fix_tui_ux_findings_specs_inventory_tui_spec_pie_contextual [INFERRED 0.85]
- **Flujo de ingesta de escaneos autenticados** — openspec_specs_api_contract_spec_ingesta_de_escaneos_autenticada, openspec_specs_agent_tokens_spec_alcance_limitado_del_token_de_agente, openspec_specs_scan_ingestion_spec_contrato_de_escaneo_versionado, openspec_specs_scan_ingestion_spec_reemplazo_atomico_por_host, openspec_specs_scan_push_spec_payload_de_push_v2_acotado, openspec_specs_scan_ingestion_spec_hallazgos_de_exposicion_en_la_ingesta, openspec_specs_scan_ingestion_spec_reflejo_atomico_del_snapshot_de_triage [INFERRED 0.85]
- **Degradación explícita de fuentes externas con caché local** — openspec_specs_cve_context_spec_degradacion_explicita, openspec_specs_cve_news_spec_cache_diaria_y_degradacion_explicita, openspec_specs_cve_sources_spec_cache_con_vencimiento_y_degradacion, openspec_specs_distro_discovery_spec_degradacion_por_familia_sin_fuente_nativa, openspec_specs_inventory_tui_spec_estados_de_degradacion [INFERRED 0.75]
- **Remediación y presentación de hallazgos en la TUI** — openspec_specs_inventory_tui_spec_solucion_en_panel_propio, openspec_specs_inventory_tui_spec_solucion_coherente_con_el_entorno, openspec_specs_inventory_tui_spec_contexto_externo_por_hallazgo, openspec_specs_inventory_tui_spec_detalle_de_cves, openspec_specs_remediation_spec_plan_de_remediacion_por_hallazgo, openspec_specs_remediation_spec_pasos_para_hallazgos_de_exposicion, openspec_specs_host_exposure_spec_telnet_a_la_escucha [INFERRED 0.75]

## Communities (306 total, 116 thin omitted)

### Community 0 - "Inventario y utilidades Go"
Cohesion: 0.05
Nodes (148): Product, snapshot, containerJSON, FixtureHost, mibTCP6RowOwnerPID, mibTCPRowOwnerPID, registryEntry, tcpRow (+140 more)

### Community 1 - "Pruebas de inventario SSH"
Cohesion: 0.03
Nodes (115): NewJSON(), loadFixture(), TestJSONByProductsFiltraYOrdena(), TestJSONByProductsInexistenteDevuelveVacio(), TestJSONCounts(), TestJSONLoadMissingFile(), TestJSONLoadSnapshot(), TestJSONProductsDelSnapshot() (+107 more)

### Community 2 - "Tests del panel web"
Cohesion: 0.05
Nodes (93): fakePanelSyncer, TestPanelAliasEnConflictoVisible(), TestPanelAltaErrorConservaReturnTo(), TestPanelDetalleInexistenteHTML(), TestPanelFiltrosInvalidosConservanStack(), TestPanelRangoFechasInvertido(), TestPanelRedirigeWatchlistGET(), filtroPanelSinRestricciones() (+85 more)

### Community 3 - "Almacenamiento y contexto"
Cohesion: 0.04
Nodes (29): JSONStore, ProductLister, fakeRunner, countingRunner, fakeRunner, fakePinger, fakeScanTokens, Count (+21 more)

### Community 4 - "Autenticación de agentes"
Cohesion: 0.10
Nodes (63): agentTokenCommand(), agentTokenIssue(), agentTokenRevoke(), agentTokenUsage(), openAgentTokenStore(), runAgentToken(), openFakeTokens(), TestAgentTokenAyuda() (+55 more)

### Community 5 - "Enriquecimiento CVE y EPSS"
Cohesion: 0.05
Nodes (66): newEnricher(), CacheStore, Downloader, EPSSCatalog, EPSSEntry, epssRow, fakeDownloader, httpDownloader (+58 more)

### Community 6 - "Handlers del panel"
Cohesion: 0.05
Nodes (64): MascotaEstado, MascotaView, panelBajaView, panelDetalleView, panelFiltros, panelForm, panelFuenteView, panelHallazgoView (+56 more)

### Community 7 - "Voz de noticias"
Cohesion: 0.07
Nodes (63): hallazgoCVE, metadatosCVE, noticiaConVoz, noticiasDB, NoticiasHandler, noticiaVozResp, extraerCVEs(), clasificarHallazgos() (+55 more)

### Community 8 - "Descubrimiento de paquetes Linux"
Cohesion: 0.04
Nodes (63): Container, DetectOptions, DpkgBackend, ExecStart, FixtureRunner, PackageBackend, PacmanBackend, Unit (+55 more)

### Community 9 - "Interacción TUI"
Cohesion: 0.06
Nodes (14): clamp(), eventKey(), findCVEIndex(), clickModel(), modelStateKey(), TestAgrandarTerminalRellenaListaPrioridad(), TestCambiosDesplazaEn80x14(), TestFiltroSinResultadosYTeclasDeSalida() (+6 more)

### Community 10 - "Servidor principal"
Cohesion: 0.10
Nodes (15): searchHit, searchResponse, CategoriaResult, panelSessionKey, SyncResult, containsIdentifier(), isDigit(), normalizeStories() (+7 more)

### Community 11 - "Modelo TUI principal"
Cohesion: 0.09
Nodes (8): surveyWindow(), fill(), padLeft(), padRight(), truncate(), Model, popupPanelKind, surveyResultState

### Community 12 - "Sincronización de CVEs"
Cohesion: 0.18
Nodes (12): euvdItem, euvdResponse, NVD, NVDClient, euvdRecord(), parseEUVDTime(), splitLines(), NewNVD() (+4 more)

### Community 13 - "HTTP y CSRF del panel"
Cohesion: 0.09
Nodes (28): decodificarJSON(), TestCrearCVEConBodyChicoInvalidoSigueSiendo400(), TestCrearCVEReportaBodyDemasiadoGrande(), TestCrearNoticiaReportaBodyDemasiadoGrande(), TestCrearCVEsinFecha(), TestCVESyncRespondeFuentes(), writeSyncResponse(), csrfDe() (+20 more)

### Community 14 - "Planes de remediación"
Cohesion: 0.14
Nodes (50): Candidate, allInterfacesContainerPlan(), allInterfacesHostPlan(), allInterfacesLinuxPlan(), allInterfacesPlan(), allInterfacesWindowsPlan(), containerRef(), containerSubject() (+42 more)

### Community 15 - "Mascota Ping"
Cohesion: 0.06
Nodes (35): Event, normalizarPingFrame(), pingArt(), pingArtFrame(), pingBar(), pingBarSegs(), pingCaption(), pingRow() (+27 more)

### Community 16 - "Contexto y tests TUI"
Cohesion: 0.10
Nodes (43): fechaCorta(), collectMsgs(), contextTestModel(), syncModel(), TestCloseCancelaContextoDeCarga(), TestContextoActualizaAlCambiarSeleccion(), TestContextoAnchoReducidoSinDesborde(), TestContextoAvisoDeCacheVencida() (+35 more)

### Community 17 - "Almacén del panel (fakes)"
Cohesion: 0.06
Nodes (18): fakePanelStore, PanelStore, Finding, ScanDetail, Source, buildFindings(), Entry, Cobertura (+10 more)

### Community 18 - "Watchlist TUI"
Cohesion: 0.07
Nodes (22): checkWatchlistConflicts(), scanWatchlist(), pingTickCmd(), surveySubmitCmd(), cveYear(), matchWatchlist(), mergeLabels(), sortWatchlistItems() (+14 more)

### Community 19 - "Carga de bundles"
Cohesion: 0.08
Nodes (29): AccessSource, Store, Selection, accessSource(), Options, catalogProductKeys(), containsString(), cveEvidence() (+21 more)

### Community 20 - "Descubrimiento Windows"
Cohesion: 0.07
Nodes (46): HostInfo, scmRecord, TCPListener, WindowsService, windowsSources, TestParseListeningAmbitoYDedupe(), addAddress(), broaderScope() (+38 more)

### Community 21 - "Autenticación del panel"
Cohesion: 0.11
Nodes (31): panelSession, rateWindow, windowEntry, claveValida(), PanelAuth, iguales(), metodoSeguro(), newRateWindow() (+23 more)

### Community 22 - "Tipos NVD"
Cohesion: 0.09
Nodes (45): TestMapCVEConservaReferences(), baseSeverity(), CanonicalizarProducto(), cvssScoreVector(), englishDescription(), Reference, mapCVE(), mapReferences() (+37 more)

### Community 23 - "Especificaciones Windows y push"
Cohesion: 0.04
Nodes (42): contract_version=1, Migración 000006_scan_ingestion, Reemplazo atómico por host, Contrato versionado de inventory --json, CPE anidado {vendor, product}, Endpoint POST /api/scans, Frescura por host, Capacidad scan-ingestion (F7) (+34 more)

### Community 24 - "Detalle CVE en TUI"
Cohesion: 0.09
Nodes (16): CVE, detalleVoz(), actionLabel(), cleanSummary(), description(), evidencePortLabel(), findingKindLabel(), oneLine() (+8 more)

### Community 25 - "Carga nativa Windows"
Cohesion: 0.07
Nodes (43): NewNative(), TestContainersInvalidOutputDegrada(), TestContainersNative(), TestContainersUnsupportedNoInventaCero(), archRunner(), TestArchSinFuenteNoCargaCatalogoDebian(), TestCatalogoExplicitoSeRespetaEnArch(), TestDebianSinFuenteMantieneFallback() (+35 more)

### Community 26 - "Cadena de fuentes CVE"
Cohesion: 0.07
Nodes (41): TestInventarioDeclaraFuentesDegradadas(), NewChain(), completeRecord(), newMemoryCache(), ptr(), TestChainCacheVencidaRefresca(), TestChainCacheVigenteSinRed(), TestChainCompletaCamposFaltantes() (+33 more)

### Community 27 - "Ingesta de escaneos"
Cohesion: 0.08
Nodes (27): fakeScanStore, CPE, Derivation, Derive(), Item, payloadDemo(), TestDerivarItems(), TestEtiquetaDuplicada() (+19 more)

### Community 28 - "Decisiones de arquitectura"
Cohesion: 0.06
Nodes (21): Reemplazo de Trivy por detección nativa de CVEs, Fuente de detección según familia, Detalle de CVEs en TUI con fuente nativa, Cruce contra el catálogo de CVEs con fuentes nativas, Detección nativa por versión exacta, Panel Contexto de CVE en la TUI, Caché local por CVE y fuente y degradación explícita, Menciones en Hacker News (+13 more)

### Community 29 - "Sincronización CNA"
Cohesion: 0.09
Nodes (18): cveSyncDB, CVESyncHandler, SyncResponse, Source, TestEnriquecerCNAEsperaRequestLentaDentroDelPresupuesto(), TestEnriquecerCNAUsaPresupuestoConfigurado(), TestEnriquecerProductosCNAOmiteCVEsConProductosDeNVD(), TestEnriquecerProductosCNAUsaFuenteCNA() (+10 more)

### Community 30 - "Arranque del servidor"
Cohesion: 0.07
Nodes (35): TestNewCVESourcesOrden(), logRequests(), newHTTPServer(), main(), newCVESources(), parseDrainTimeout(), registrarPanel(), runBackfill() (+27 more)

### Community 31 - "Watchlist"
Cohesion: 0.18
Nodes (12): panelMaquinaFilaView, panelMaquinasView, Coincide(), OrdenarMatches(), rangoMatch(), TestCoincideAlias(), TestCoincideAliasDeItemExacto(), TestCoincideExact() (+4 more)

### Community 32 - "Informe UX de la TUI"
Cohesion: 0.07
Nodes (40): Límites que declarar en la demo, Storyboard de la demo de 90 s, Secuencia exacta de teclas de la demo, Exposición del host en la TUI, Prioridad y filtro en la TUI, Teclas y pie contextual de la TUI, Tecnologías y encuesta de inicio, Estilo lazygit de la TUI (+32 more)

### Community 33 - "Mapeo de servicios Windows"
Cohesion: 0.11
Nodes (28): CPE, Product, WindowsHints, WindowsSoftware, TestResolveUnitExponeCPE(), TestIntersectPortsConservaAmbito(), fillProduct(), resolveContainer() (+20 more)

### Community 34 - "Descubrimiento por distribución"
Cohesion: 0.07
Nodes (38): archRunner(), containsWarning(), discoverArch(), TestArchApacheResuelveApache2(), TestArchSambaResuelveSamba(), TestArchSSHResuelveOpenSSH(), TestArchUnidadSinMapping(), TestDiscoverArchResuelveServicios() (+30 more)

### Community 35 - "Contratos de API y push"
Cohesion: 0.07
Nodes (39): Contrato v2 extensible con campos opcionales de SO, DetalleMaquina lee payload JSONB, Filtro por host en MatchesPanel, Migración 000010_scan_host_os, BuildPayload empuja SO y servicios no internos, Rutas /maquinas y /maquinas/{host}, Vista de máquinas en el panel web, Inventario por CLI con metadatos de SO (+31 more)

### Community 36 - "Encuesta de onboarding"
Cohesion: 0.11
Nodes (20): addSurveyDraft(), sendSurvey(), surveyModel(), TestEncuestaDescarteConConfirmacion(), TestEtiquetasDeBotonesBreves(), TestSurveyBorradorNoPersisteHastaEnviar(), TestSurveyCerrarDesdeTecnologiasVuelveATecnologias(), TestSurveyEditValidacionVisible() (+12 more)

### Community 37 - "Fuentes HN y NVD"
Cohesion: 0.11
Nodes (20): CacheStore, fixtureEntry, HNClient, NVDClient, Options, analyzeReferences(), degradedHN(), degradedNVD() (+12 more)

### Community 38 - "Paginación de API"
Cohesion: 0.10
Nodes (29): Cursor, cveDB, CVEsHandler, filaPrueba, Paginated, TestCrearYListarCVESeveridadNormalizada(), TestListarCVEsConFechaNula(), TestParseFecha() (+21 more)

### Community 39 - "Cálculo de prioridad"
Cohesion: 0.09
Nodes (24): severityText(), TestOutputIncluyePrioridadYHidden(), TestOutputIncluyeAlertaYFuenteCSIRT(), TestBuildExcepcionAlertaCSIRT(), TestDecideCVEConAlertaCSIRT(), actionReason(), Build(), Decide() (+16 more)

### Community 40 - "Fuente OSV"
Cohesion: 0.12
Nodes (20): CacheStore, HTTPDoer, osvAffected, OSVClient, OSVQuerier, osvQueryPackage, osvQueryRequest, osvResponse (+12 more)

### Community 41 - "Tests de almacén PostgreSQL"
Cohesion: 0.14
Nodes (31): aplicarSeed(), integrationPool(), TestIntegracionCreateListDelete(), TestIntegracionMatchesConDatosReales(), TestIntegracionMigracionNormalizaProductosCNA(), TestIntegracionPanelPaginacionSinOmitir(), TestPanelHost(), TestSeedIdempotente() (+23 more)

### Community 42 - "Cliente HTTP con caché"
Cohesion: 0.11
Nodes (15): Lister, monthNumber(), parseLast(), parseLastDate(), nullableFecha(), ptrTime(), resolveScannedAt(), decodePayload() (+7 more)

### Community 43 - "Comparación de escaneos"
Cohesion: 0.10
Nodes (29): State, changedFields(), changeOf(), Compare(), Change, Diff, index(), sameText() (+21 more)

### Community 44 - "Revisión de inventario"
Cohesion: 0.10
Nodes (32): Count, Inventory, Totals, DiscoverWindows(), DiscoverWindowsData(), TestDetectWindowsSinFixturesFalla(), TestDiscoverWindowsRealFueraDeWindowsFalla(), evidenceFor() (+24 more)

### Community 45 - "Panel de máquinas"
Cohesion: 0.09
Nodes (14): PanelSyncer, panelSyncEstado, TestPanelFiltroFechaChileNoRetrocede(), edadRelativa(), estadoSync(), PanelHandler, familiaBackendTexto(), resumenSOTexto() (+6 more)

### Community 46 - "Contexto externo TUI"
Cohesion: 0.12
Nodes (21): contextHNCmd(), contextNVDCmd(), emptySourceLines(), envolverFragmentos(), estiloTipoVoz(), etiquetaClave(), etiquetaEstado(), etiquetaTipo() (+13 more)

### Community 47 - "Diseño de voz"
Cohesion: 0.07
Nodes (31): Decodificador CVE 5.x compartido, Paquete internal/cvesources, Coincidencia exacta por alias en EUVD, Fusión por campo con precedencia, NVD como fuente de enriquecimiento, Caché en dos niveles (SQLite/Postgres), Cadena de respaldo de fuentes de CVE, Caché con vencimiento y degradación (+23 more)

### Community 48 - "Diseño de agente y watchlist"
Cohesion: 0.07
Nodes (31): Design: tabla agent_identity y UUID v4 en SQLite, Design: scanpush client (ConfigFromEnv, Client.Push), Design: conflicto host/agent_id (409), Design: migración 000008 idempotente y rollback, Design: soft-delete y unicidad parcial en watchlist_items, Design: tokens de agente y migración 000008, Design: inventory --push y watch con Deps.Push, Identidad persistente del agente (agent_id) (+23 more)

### Community 49 - "Fuente Arch Linux"
Cohesion: 0.11
Nodes (19): ArchFetcher, ArchGroup, ArchResult, ArchSource, fakeArchFetcher, archPackageAffected(), archSeverity(), ArchVulnerabilities() (+11 more)

### Community 50 - "Panel de máquinas y triage"
Cohesion: 0.08
Nodes (21): Migración 000012_panel_findings_triage_seen, Panel de máquinas enriquecido, Persistencia aditiva e idempotente, Snapshot de hallazgos en push v3, Snapshot de triage local, Último contacto por host, Requisito: último contacto en contactos autenticados de ingesta, Requisito: hallazgos enriquecidos y exposición en vistas de máquina (+13 more)

### Community 51 - "Decodificación de inventario"
Cohesion: 0.12
Nodes (28): TestContratoInventoryJSON(), Decode(), NormalizarHost(), TestDecodeEscaneoAntiguoSinSO(), TestDecodeExigeAgentID(), TestDecodeFechaAusente(), TestDecodeHostInvalido(), TestDecodeMetadatosSO() (+20 more)

### Community 52 - "Registros y fusión de datos"
Cohesion: 0.10
Nodes (10): fakeSource, FixtureSource, memoryCache, fallbackSource, NewFixtureSource(), Product, Record, Merge() (+2 more)

### Community 53 - "Guía de remediación"
Cohesion: 0.22
Nodes (26): For(), cveCandidate(), planText(), TestContextoEntorno(), TestCVEArch(), TestCVEContenedor(), TestCVEContenedorGenerico(), TestCVEDebian() (+18 more)

### Community 54 - "Onboarding watchlist TUI"
Cohesion: 0.08
Nodes (21): Evidencia manual de encuesta y pestañas, Layout de inventario con pestañas, Navegación por pestañas 1-5, Pestaña Agente en trabajo (requisito), Encuesta de inicio (requisito), Persistencia local de la watchlist, Vista de tecnologías, Barra de pestañas (+13 more)

### Community 55 - "Autenticación de escaneos"
Cohesion: 0.13
Nodes (21): registrarScans(), TestIngestHandlerSinAPIKey(), TestIngestHandlerTokenInvalido(), TestRegistrarScansConToken(), TestRutaScansRegistrada(), ScanPrincipal, scanPrincipalKey, bearerToken() (+13 more)

### Community 56 - "Decodificación CVE5"
Cohesion: 0.14
Nodes (24): cve5Affected, cve5Container, cve5Containers, cve5CVSS, cve5Description, cve5Document, cve5Metadata, cve5Reference (+16 more)

### Community 57 - "Detección de entorno runtime"
Cohesion: 0.14
Nodes (15): containerContext(), ContainerLabel(), Detect(), detectFromProc(), environmentFromText(), ForceHost(), Environment, LabelRuntime() (+7 more)

### Community 58 - "Resolución CVE backfill"
Cohesion: 0.13
Nodes (11): fakeNVDClient, cveSource, fakeBackfillSource, fakeRecentSource, fakeSyncError, nvdRecord(), agregarProductosCNA(), cveFromRecord() (+3 more)

### Community 59 - "Estado de triage"
Cohesion: 0.13
Nodes (20): buildTriage(), TestTriageEstadoInvalidoNoEscribe(), TriageEntry, State, BuildPlan(), changedKeys(), countSummary(), indexCandidates() (+12 more)

### Community 60 - "alerts"
Cohesion: 0.13
Nodes (13): Alert, Loader, itemCode(), latestDate(), matchAlerts(), resolveDate(), wantedIDs(), sortAlerts() (+5 more)

### Community 61 - "syncCategoria"
Cohesion: 0.11
Nodes (10): catResult, fakeCVESourceLento, fakeNewsSourceLento, fakeSource, newsSource, SyncHandler, Item, TestSyncHandlerRechazaSyncSimultaneo() (+2 more)

### Community 62 - "decode.go"
Cohesion: 0.15
Nodes (18): metadatosSO, wirePayload, wireTriageEntry, nombreServicioValido(), textoHallazgo(), textoNotaTriage(), validarAgentID(), validarFecha() (+10 more)

### Community 63 - "news_test.go"
Cohesion: 0.19
Nodes (20): New(), newHTTPDownloader(), alertDoc(), pageOf(), TestEstadoFuenteEstructurado(), TestHTTPDownloaderEnviaUserAgentSkad(), TestHTTPDownloaderLimiteDiezPorMinuto(), TestLoadCacheCorruptoDevuelveError() (+12 more)

### Community 64 - "Capacidad panel-auth F4"
Cohesion: 0.10
Nodes (20): PANEL_COOKIE_SECURE, Flujo de login del panel, Protección CSRF ligada a sesión, Login con API key, Capacidad panel-auth (F4), Bind público con auth obligatoria, Rate limit por IP del panel, Headers de seguridad del panel (+12 more)

### Community 65 - "Detección de familia"
Cohesion: 0.12
Nodes (22): Degradación por familia sin fuente nativa, Detección de familia, distro-discovery Specification, Resolución de productos Arch, Estados de degradación, Demo determinista con fixtures, Descubre servicios locales, local-inventory Specification (+14 more)

### Community 66 - "KeyUser"
Cohesion: 0.12
Nodes (14): fakeKeys, HomeKeys, KeySource, NoKeys, Profile, WindowsKeys, countKeys(), defaultKeys() (+6 more)

### Community 67 - "parseWatchOptions"
Cohesion: 0.13
Nodes (19): resolveMinSeverity(), TestResolveMinSeverity(), TestResolveMinSeverityEntorno(), TestResolveMinSeverityFlagGanaSobreEntorno(), TestResolveMinSeverityInvalido(), newPushFunc(), parseWatchOptions(), TestWatchConfigInvalida() (+11 more)

### Community 68 - "Cache"
Cohesion: 0.16
Nodes (7): fakeCache, memCache, fakeCache, Cache, CacheStore, fakeCache, fakeCache

### Community 69 - "loader_test.go"
Cohesion: 0.24
Nodes (18): TestDemoCVEContextoTieneEntradas(), New(), ReferenceSource(), newFakeCache(), TestCacheCorruptaSeIgnora(), TestEstadoFuenteEstructurado(), TestFixturesCVEConocido(), TestFixturesCVESinEntrada() (+10 more)

### Community 70 - "net/http.Client"
Cohesion: 0.15
Nodes (12): CIRCL, circlListItem, CVEOrg, EUVD, fetchCVE5ByID(), itemCVEIDs(), containsAlias(), loadFixtureFile() (+4 more)

### Community 71 - "config_test.go"
Cohesion: 0.19
Nodes (19): setBaseEnv(), TestLoadExigeDatabaseURL(), TestLoadHostStaleAfter(), TestLoadOptionalNoExigeDatabaseURL(), TestLoadOptionalRechazaEnteroInvalido(), TestLoadPanelAceptaBindPublico(), TestLoadPanelAceptaLoopback(), TestLoadPanelConfigValida() (+11 more)

### Community 72 - "AffectedProduct"
Cohesion: 0.15
Nodes (13): LoadFixture(), TestMSRCFixtureParse(), TestMSRCHTTPNo200EsError(), TestMSRCJSONInvalido(), TestMSRCPaginacion(), Dataset, affectedPage, AffectedProduct (+5 more)

### Community 73 - "Layout priorizado estable UX-01"
Cohesion: 0.14
Nodes (13): Evidencia de verificación manual de la TUI (2026-12-17), Layout priorizado estable (UX-01, UX-02, UX-03, UX-14, UX-16), Pie contextual y etiquetas (UX-05, UX-07, UX-08, UX-09, UX-10, UX-15), Requisito: etiquetas de botones de una o dos palabras, Requisito: ID de CVE completo en filas priorizadas, Requisito: navegación y desplazamiento de los cuatro paneles, Requisito: paginación reversible de la lista priorizada, Requisito: paneles priorizados proporcionales (+5 more)

### Community 74 - "Chain"
Cohesion: 0.16
Nodes (12): newMetadataChain(), Config, FixtureSet, Build(), Cache, Chain, LoadFixtureSet(), fixtureChain() (+4 more)

### Community 75 - "Client"
Cohesion: 0.15
Nodes (8): fakeHN, Client, Mention, mentionLess(), normalizeMentions(), sortMentions(), SearchStory, httpDownloader

### Community 76 - "time.Duration"
Cohesion: 0.14
Nodes (7): fakeNVD, Options, ArchHTTPClient, cveRateLimiter, fuenteCNALenta, doGET(), parseRetryAfter()

### Community 77 - "detect.go"
Cohesion: 0.24
Nodes (16): SeverityBySource, SourceFindings, catalogSeverity(), copySeverityBySource(), DisplaySeverity(), firstLine(), Vulnerability, highestSeverity() (+8 more)

### Community 78 - "config.go"
Cohesion: 0.22
Nodes (15): TestValidarWebhookURL(), ValidarWebhookURL(), ConfigFromEnv(), DefaultConfig(), Config, parseDuration(), parseHour(), parsePositiveInt() (+7 more)

### Community 79 - "BuildCatalog"
Cohesion: 0.16
Nodes (15): BuildCatalog(), catalogEntry(), fixedVersion(), groupAffected(), lowestFixedBuild(), TestMSRCCatalogByProducts(), TestMSRCCatalogCounts(), TestMSRCCatalogFuente() (+7 more)

### Community 80 - "io.Writer"
Cohesion: 0.17
Nodes (15): formatPorts(), orDash(), printCandidateList(), printChanges(), printInventory(), printPriority(), escribirJSON(), guardarTriage() (+7 more)

### Community 81 - "Local Deterministic Remediation Planner"
Cohesion: 0.14
Nodes (17): Change: add-tui-remediation-guidance, Guía de CVE por familia de paquetes, Desplazamiento del detalle priorizado, Hallazgos de exposición (Telnet, SSH sin uso, todas las interfaces), Local Deterministic Remediation Planner (internal/remediation), Panel Solución de la TUI, Requirement: Desplazamiento del detalle priorizado (inventory-tui), Requirement: Solución en panel propio (inventory-tui) (+9 more)

### Community 82 - "runTUI"
Cohesion: 0.18
Nodes (14): resolveDistro(), TestCatalogExplicitoSoloConFlag(), TestResolveDistroFlagGana(), TestResolveDistroInvalido(), demoOptions(), flagWasSet(), TestNoSurveyFlagYWiringWatchlist(), newNews() (+6 more)

### Community 83 - "config.go"
Cohesion: 0.23
Nodes (11): cargarZonaYPanelSince(), getEnv(), getEnvBool(), getEnvDuration(), getEnvFloat(), getEnvInt(), Config, Load() (+3 more)

### Community 84 - "AccessLog"
Cohesion: 0.17
Nodes (11): AccessRecord, fakeAccess, LinuxAccess, NoAccess, WindowsAccess, AccessLog, indexAccess(), loadAccess() (+3 more)

### Community 85 - "parse.go"
Cohesion: 0.24
Nodes (14): parseAlert(), ParseAlerts(), parseCVEs(), contains(), TestParseAlertsFixture(), TestParseAlertsItemSinCodigo(), TestParseAlertsItemsVacio(), TestParseAlertsJSONInvalido() (+6 more)

### Community 86 - "Diseño del panel local"
Cohesion: 0.16
Nodes (15): Regla: leer DESIGN.md antes de UI, CSP estricta y prohibición de JS inline, Matching explicable (exact, vendor, alias), Modelo de datos del panel (watchlist y cves), Diseño del panel local de CVEs, Rediseño visual del panel (2026-12-15), Panel server-rendered sin JS, Sistema visual del panel (+7 more)

### Community 87 - "Message"
Cohesion: 0.16
Nodes (6): Multi, Message, Transport, formatRFC5424(), fakeTransport, transportWithOrder

### Community 88 - "watchCommand"
Cohesion: 0.21
Nodes (14): logResult(), runCycles(), runWatch(), TestWatchCiclos(), TestWatchErrorNoMataElLoop(), TestWatchEsperaCicloEnCurso(), TestWatchOnceUnSoloCiclo(), TestWatchTimeoutCancelaCiclo() (+6 more)

### Community 90 - "alert.go"
Cohesion: 0.27
Nodes (12): Summary, Event, Finding, Source, NewAlert(), NewSummary(), TestEventoAlertaJSON(), TestEventoResumenJSON() (+4 more)

### Community 91 - "Store"
Cohesion: 0.18
Nodes (6): Report, Store, SortCVEs(), TestYearOf(), yearOf(), normalizeProduct()

### Community 92 - "Resolve"
Cohesion: 0.21
Nodes (7): SourceStatus, cacheWarnings(), estadoProgresoFuente(), joinedNames(), statusRank(), appendUnique(), sortStatuses()

### Community 93 - "NewStore"
Cohesion: 0.24
Nodes (11): call, fakeRunner, Resolver, NewStore(), sourceReport(), TestStoreCoverYMuestraCero(), TestStoreDeduplicaCVEYConservaLaMejorVersion(), TestStoreProductsIncluyeEscaneadosYCubiertos() (+3 more)

### Community 94 - "footerItems"
Cohesion: 0.19
Nodes (8): validFocus(), footerItems(), focus, footerHit, footerItem, surveyFocus, surveyState, viewMode

### Community 95 - "Ingesta de escaneos autenticada"
Cohesion: 0.16
Nodes (14): agent-tokens Specification, Alcance limitado del token de agente, Emisión de tokens por agente, Revocación individual de tokens, Ingesta de escaneos autenticada, Push de escaneo en cada ciclo, Identidad de agente en el inventario JSON, Contrato de escaneo versionado (+6 more)

### Community 96 - "inventory-tui Specification"
Cohesion: 0.18
Nodes (14): Consulta de alertas del CSIRT, Cruce por identificador de CVE, cve-news Specification, Entorno de ejecución host o contenedor, Detalle de CVEs, inventory-tui Specification, Layout de inventario, Mascota Ping en la cabecera (+6 more)

### Community 97 - "sync.Mutex"
Cohesion: 0.19
Nodes (4): fakeCNASource, fuenteCNABloqueada, openDailyFile(), dailyFile

### Community 98 - "postgres.go"
Cohesion: 0.24
Nodes (3): Store, New(), pool

### Community 99 - "Design static ping route"
Cohesion: 0.18
Nodes (13): Design: CSP con img-src 'self', Design: modelo de vista del ánimo, Design: static ping route with allowlist, Design: isotipo en cabecera, login y resumen, Change: add-ping-mascot-web, Ruta estática GET /static/ping/{archivo}.svg, Ánimo de Ping según totales (al-dia, tranquilo, alerta), Ping SVG brand assets (5 archivos) (+5 more)

### Community 100 - "cve-sources Specification"
Cohesion: 0.18
Nodes (13): Backfill de CVEs anteriores, cve-enrichment Specification, Extracción completa de productos CPE, Persistencia transaccional y reemplazo de productos, Procedencia del enriquecimiento, Cadena ordenada con respaldo, cve-sources Specification, Enriquecimiento NVD de CPE y CVSS (+5 more)

### Community 101 - "Hallazgos enriquecidos y exposición"
Cohesion: 0.22
Nodes (13): Accesos SSH sin uso, host-exposure Specification, Servicios en todas las interfaces, Telnet a la escucha, Hallazgos enriquecidos y exposición en las vistas de máquina, Pasos para hallazgos de exposición, Hallazgos CVE enriquecidos en la ingesta, Hallazgos de exposición en la ingesta (+5 more)

### Community 102 - "Service"
Cohesion: 0.18
Nodes (8): addService(), Service, sshServiceName(), matches(), serviceMatchesKey(), findServiceIndex(), serviceIdentity(), serviceIcon()

### Community 103 - "000005_watchlist_panel.up.sql"
Cohesion: 0.27
Nodes (10): idx_cve_products_product, idx_cve_products_vendor_product, idx_cves_backfill, idx_cves_severidad_fecha, idx_sync_runs_kind_started, idx_watchlist_aliases_alias, public.cve_products, public.sync_runs (+2 more)

### Community 104 - "Flujo de cambio de"
Cohesion: 0.20
Nodes (11): Comando /opsx-archive, Comando /opsx-sync, Skill cambio-negocio, Skill openspec-archive-change, Skill openspec-sync-specs, BDD (escenarios con test), Flujo de cambio de negocio, Clasificación de cambios: negocio vs técnico (+3 more)

### Community 105 - "NewWebhook"
Cohesion: 0.20
Nodes (9): Webhook, NewMulti(), TestMultiEnviaATodos(), TestMultiUnCanalCaidoNoBloquea(), NewWebhook(), TestWebhookEnviaJSON(), TestWebhookErrorNoFiltraToken(), TestWebhookTimeout() (+1 more)

### Community 106 - "inventoryCommand"
Cohesion: 0.24
Nodes (8): resolveScanHost(), TestResolveHost(), inventoryCommand(), resolveInventoryHost(), runInventory(), TestInventoryJSONIncluyeAgentID(), TestInventoryPush(), TestInventoryPushIncluyeTriage()

### Community 107 - "main"
Cohesion: 0.31
Nodes (9): demoArgs(), main(), parseCommand(), TestDemoArgs(), TestParseCommand(), TestVersionLine(), usage(), versionLine() (+1 more)

### Community 108 - "native.go"
Cohesion: 0.35
Nodes (7): NativeResult, Query, Native, SourceDate, isArchFamily(), isOSVFamily(), nativeSource()

### Community 109 - "readFixture"
Cohesion: 0.27
Nodes (10): NewCIRCL(), TestCIRCLByID(), TestCIRCLEstados(), TestListadoCIRCLFiltraSince(), readFixture(), NewEUVD(), euvdServer(), TestEUVDCoincidenciaExacta() (+2 more)

### Community 110 - "fixtureOptions"
Cohesion: 0.25
Nodes (10): chdirConDemo(), demoPath(), fixtureOptions(), TestLoadMappingExplicitoInvalidoNoUsaEmbebido(), TestLoadMappingExplicitoPorDefectoAusenteNoUsaEmbebido(), TestLoadMappingPorDefectoCorruptoNoUsaEmbebido(), TestLoadPrefiereMappingPorDefectoSobreEmbebido(), TestLoadSinMappingEnDisco() (+2 more)

### Community 111 - "RunCycle"
Cohesion: 0.36
Nodes (11): Drain(), RunCycle(), alertBundle(), openWatchStore(), TestCicloEncolaPorCanal(), TestCicloNoAlertaSinGuardado(), TestCycleDosCorridasUnEvento(), TestDrainReintentaPendiente() (+3 more)

### Community 112 - "Mascota Ping en la"
Cohesion: 0.22
Nodes (11): Geometría fija 12x6 de Ping, Módulo internal/tui/ping.go, Tramos con tono semántico pingSeg, Precedencia del ánimo de Ping, Recursos de marca docs/brand, showPing y umbral 100x45, Mascota Ping en la TUI, Ánimo de Ping según el estado (+3 more)

### Community 113 - "Track C Escáner local"
Cohesion: 0.22
Nodes (10): Job checks (test, vet, gofmt, build), Job mirror-github, Pipeline CI GitLab, Job windows-cross, TDD (rojo, verde, refactor), C10: Escáner nativo en Windows, C8: Ejecución continua e integración Wazuh, Cambio de dirección (2026-12-03) (+2 more)

### Community 114 - "API HTTP de skad"
Cohesion: 0.27
Nodes (10): Acceso y seguridad del panel, API HTTP de skad, Autenticación Bearer de la API, Filtros y formatos de fecha de la API, Paginación por cursor, Tokens de agente, Voz determinista en /api/noticias, Validación al arranque (+2 more)

### Community 115 - "Servidor y API HTTP"
Cohesion: 0.22
Nodes (10): Detección nativa de CVEs desde la demo, Flags de la TUI y el inventario, Catálogo demo de Debian, Cierre del TODO-DEMO, Flujo de cambios SDD, Historial Track C escáner local, Detección nativa de CVEs, Cadena de fuentes de metadatos CVE (+2 more)

### Community 116 - "Login y sesión del"
Cohesion: 0.20
Nodes (10): Acceso y seguridad del panel, Historial F3 panel local, Historial F4 auth del panel, Historial P0 correctitud, Historial de ítems cerrados, Arranque del servidor, Login y sesión del panel, Rate limit y headers de seguridad (+2 more)

### Community 117 - "DefaultPath"
Cohesion: 0.22
Nodes (10): TestDefaultPathLinuxConservaXDG(), TestDefaultPathWindows(), dataPath(), DefaultPath(), defaultPath(), legacyPath(), TestDefaultPathCaeAlHome(), TestDefaultPathPrefiereHistorialNuevo() (+2 more)

### Community 118 - "Especificación local-panel rutas páginas"
Cohesion: 0.20
Nodes (3): Requisito: Fechas de entrada consistentes, Requisito: Sync exclusivo por tipo, Especificación local-panel: rutas, páginas, filtros y paginación

### Community 119 - "Progreso de carga y"
Cohesion: 0.20
Nodes (5): Progreso de carga y fuentes en la TUI, Requisito: progreso de carga y fuentes consultadas, Tarea: eventos de progreso y emisión, Tarea: estado, captions y pantalla de carga, Requisito: layout de inventario

### Community 120 - "continuous-watch Specification"
Cohesion: 0.22
Nodes (10): Alerta inmediata solo para lo nuevo en Actuar ahora, continuous-watch Specification, Modo watch con ciclos periódicos, Diff entre escaneos, Escaneo por ciclo de watch, Persistencia local de escaneos, scan-history Specification, Comando de triage (+2 more)

### Community 121 - "NewSyslog"
Cohesion: 0.25
Nodes (8): Syslog, transports(), NewSyslog(), ParseSyslogAddr(), assertRFC5424(), TestSyslogAddrInvalida(), TestSyslogTCP(), TestSyslogUDP()

### Community 122 - "Distribuciones soportadas por el"
Cohesion: 0.22
Nodes (9): Distribuciones soportadas por el inventario, Discovery systemd, dpkg, podman y puertos, CI de GitLab, Descubrimiento por distribución, Escáner nativo en Windows, Requisitos de instalación, Instalación Windows experimental, Tutorial: instalar skad (+1 more)

### Community 123 - "Diseño del panel local"
Cohesion: 0.28
Nodes (9): Criterios de accesibilidad del panel, Decisiones de revisión vigentes del panel, Diseño del panel local de watchlist y CVEs, Revisión de diseño del panel de watchlist y CVEs, Decision ledger de ingeniería R1-R5, Tareas de ingeniería T1-T7, Tareas de implementación T1-T13, Índice de revisiones (+1 more)

### Community 124 - "vercmp.go"
Cohesion: 0.44
Nodes (8): TestVercmp(), isAlnum(), isAlpha(), isDigit(), parseEVR(), rpmvercmp(), takeWhile(), Vercmp()

### Community 125 - "Emit"
Cohesion: 0.31
Nodes (9): emitMSRC(), emitCSIRT(), Emit(), Observer, ObserverFrom(), TestEmitNotificaEvento(), TestEmitSinObservadorEsNoop(), TestWithObserverConservaValorPrevio() (+1 more)

### Community 126 - "Add Local Inventory TUI"
Cohesion: 0.22
Nodes (7): Carga el catálogo desde JSON o Postgres, Descubre servicios locales (requisito), Resuelve el producto curado, Catálogo de CVEs JSON/Postgres, Add Local Inventory TUI, Descubrimiento local, Mapping curado en JSON

### Community 127 - "Propuesta demo de inventario"
Cohesion: 0.22
Nodes (5): Propuesta demo de inventario local priorizado (C0-C6), Especificación host-exposure: Telnet, SSH sin uso e interfaces, Especificación inventory-tui: vista priorizada y filtro de severidad, Especificación scan-history: persistencia local y diff, Plan de tareas local scanner demo

### Community 128 - "Separación de paquetes C8"
Cohesion: 0.22
Nodes (7): internal/alert, internal/triage, internal/watch, Errores de ciclo no detienen la vigilancia, Campos comunes del evento, Contenido por tipo de evento, Estados de triage

### Community 129 - "Flujo del ciclo"
Cohesion: 0.25
Nodes (7): Capability triage, Resumen diario (propuesta), Alerta inmediata solo para lo nuevo en Actuar ahora, El ciclo no alerta sin escaneo guardado, Resumen diario (spec), Escaneo por ciclo de watch, Efecto sobre alertas y resumen

### Community 130 - "local-panel Specification"
Cohesion: 0.33
Nodes (9): api-contract Specification, Paginación estable con fechas nulas, Último contacto en contactos autenticados de ingesta, Filtros de severidad y fechas, Frescura y sync manual, local-panel Specification, Paginación de la tabla, Último contacto y hosts sin reportar (+1 more)

### Community 131 - "Skill openspec-apply-change"
Cohesion: 0.29
Nodes (8): Comando /opsx-apply, Comando /opsx-explore, Comando /opsx-propose, Comando /opsx-update, Skill openspec-apply-change, Skill openspec-explore, Skill openspec-propose, Skill openspec-update-change

### Community 132 - "StoreFromFindings"
Cohesion: 0.25
Nodes (7): TestInventarioTopeDeMetadatos(), StoreFromFindings(), MetadataLimitWarning(), missingPriority(), missingSeverity(), SelectMetadataIDs(), TestSeveridadFaltanteDesdeMetadatos()

### Community 133 - "POST /api/scans ingesta de"
Cohesion: 0.29
Nodes (8): Contrato v3 y hallazgos de scan, POST /api/scans (ingesta de escaneos), Contrato de inventario v2 y push v3, F7: Ingestión de escaneos en el servidor, F8: Colector central de escaneos, Track A: Panel y watchlist, Colector central de escaneos (agente -> servidor), F5: Alertas por email

### Community 134 - "Ingestión de escaneos POST"
Cohesion: 0.29
Nodes (8): Contrato de escaneo inventory --json, Historial F7 ingestión en servidor, Push del escaneo al servidor central, Vistas de máquinas del panel, Watchlist manual y escaneos, Ingestión de escaneos POST /api/scans, Tutorial: inventario en JSON, Navegación Panel y Máquinas

### Community 135 - "Template layout del panel"
Cohesion: 0.39
Nodes (7): Mascota Ping del panel, Rutas HTTP del panel, Sync manual del panel, Template detalle de CVE, Explicación de coincidencia en detalle CVE, Template layout del panel, Template login del panel

### Community 136 - "parseSecurityLog4624"
Cohesion: 0.32
Nodes (6): securityEvent, decodeSecurityEvents(), parseSecurityLog4624(), skipWindowsUser(), TestParseSecurityLog4624(), TestParseSecurityLog4624Invalido()

### Community 137 - "ServeHTTP"
Cohesion: 0.29
Nodes (6): HealthHandler, pinger, TestHealthHandlerBaseCaida(), TestHealthHandlerOK(), TestHealthHandlerRechazaMetodoNoGET(), TestHealthHandlerRespetaTimeout()

### Community 138 - "Wrap"
Cohesion: 0.32
Nodes (4): TestWrapMarcaAlerta(), TestWrapSinMarcasNoCambia(), Wrap(), fakeCatalog

### Community 139 - "Especificación cve-news consulta cruce"
Cohesion: 0.29
Nodes (4): Propuesta nueva fuente internal/news (CSIRT), Especificación cve-news: consulta, cruce, caché y fixtures, Detalle TUI de CVE alertado en Chile, Plan de tareas CSIRT CVE news

### Community 140 - "Severidad de CVE en"
Cohesion: 0.29
Nodes (6): Demo aislada del host (OT-02), Severidad de CVE en KEV desde metadatos (OT-01), Requisito: severidad resuelta visible en Prioridad, Requisito: demo determinista con fixtures, Requisito: severidad faltante completada por metadatos, Tarea: severidad de CVE y aislamiento de la demo

### Community 141 - "cve-context Specification"
Cohesion: 0.36
Nodes (8): Caché local por CVE y fuente, cve-context Specification, Degradación explícita, Menciones en Hacker News, Referencias de NVD, Caché diaria y degradación explícita, Caché con vencimiento y degradación, Contexto externo por hallazgo

### Community 142 - "watchlist-matching Specification"
Cohesion: 0.29
Nodes (8): Encuesta de inicio, local-watchlist Specification, Persistencia local de la watchlist, Seguimiento de CVEs por etiqueta o alias, Consulta agrupada por CVE, Modos de coincidencia explicables, Normalización de etiquetas, vendor, product y aliases, watchlist-matching Specification

### Community 143 - "triage_test.go"
Cohesion: 0.62
Nodes (6): TestTriageEstadoInvalido(), TestTriageListaTexto(), TestTriageListaVaciaJSON(), TestTriageSetYLista(), triageTestDB(), triageCommand()

### Community 144 - "Sync de CVEs y"
Cohesion: 0.29
Nodes (7): Frescura del panel desde sync_runs, Sync de CVEs y backfill, Migraciones sqlx, Schedulers y apagado ordenado, Seed de watchlist, Cadena práctica de fuentes de CVE, cvelistV5 como registro base local

### Community 145 - "readPackages"
Cohesion: 0.48
Nodes (4): ContainerInspection, ContainerRunner, ContainerScanner, filterSources()

### Community 146 - "Release"
Cohesion: 0.29
Nodes (3): Release, familyForID(), familyFromOSRelease()

### Community 147 - "Historial y diff en"
Cohesion: 0.29
Nodes (7): Historial y diff de la demo, Estructura del repositorio, Modelo de datos watchlist y cve_products, Historial P2 enriquecimiento de CVEs, Historial y diff en SQLite, Migración de rutas api-noticias-y-cves a skad, Persistencia Postgres y SQLite

### Community 148 - "Ingest"
Cohesion: 0.38
Nodes (4): ScanIngester, ScansHandler, TestIngestHandlerExito(), responderErrorIngesta()

### Community 150 - "Env"
Cohesion: 0.38
Nodes (7): matchesEnv(), contextBase(), Env, Step, planContext(), withContext(), Plan

### Community 151 - "SummaryEvent"
Cohesion: 0.33
Nodes (6): convertSources(), SummaryDue(), SummaryEvent(), TestResumenAntesDeLaHora(), TestResumenCuentaSilenciados(), TestResumenSinHallazgos()

### Community 152 - "Guía de CVEs según"
Cohesion: 0.29
Nodes (7): Solución coherente con el entorno, Contexto de entorno en el plan, Guía de CVEs según la familia de paquetes, Pasos para hallazgos de exposición, Integración del entorno en la TUI, remediation.Plan.Context, Planificador de remediación por entorno

### Community 153 - "Contrato observable de la"
Cohesion: 0.29
Nodes (3): Contrato observable de la API de noticias y CVEs, Requisito: Paginación estable con fechas nulas, Requisito: Sync por lotes atómico y observable

### Community 155 - "Requisito ayuda completa"
Cohesion: 0.38
Nodes (5): Ayuda completa (UX-13), Interacción con mouse (UX-11), Requisito: ayuda completa, Requisito: interacción con mouse, Tarea: ayuda completa y mouse

### Community 156 - "Estado de CVE consistente"
Cohesion: 0.33
Nodes (5): Estado de CVE consistente (UX-04), Requisito: estado de CVE consistente, Requisito: solución en panel propio, Requisito: plan de CVE ya cubierta por la versión instalada, Tarea: estado CVE consistente, remediación y relevantes

### Community 157 - "panel-auth Specification"
Cohesion: 0.38
Nodes (7): Panel condicionado por configuración, Headers de seguridad, Login con API key, panel-auth Specification, Protección CSRF, Rate limit por IP, Validación de la configuración del panel

### Community 158 - "skad escáner local de"
Cohesion: 0.40
Nodes (6): Job release (matriz por tag), Comando /graphify, Principio: transparencia y sinceridad, skad (escáner local de servicios y CVEs), skad-server (API HTTP y panel), Release 0.0.1 instalable y matriz de release

### Community 159 - "Ping al día logotipo"
Cohesion: 0.40
Nodes (6): Corchetes teal flanqueantes, Manifiesto C2PA de procedencia, Marca de verificación superior, Ping al día (logotipo SVG), Mascota/dispositivo con cara sonriente, Paleta de marca (#2dd4bf teal, #e5e7eb gris, #0b0d11 negro)

### Community 160 - "textoConteoHallazgos"
Cohesion: 0.40
Nodes (4): avisoDePanel(), textoConteoCVEs(), textoConteoHallazgos(), plural()

### Community 161 - "construirHallazgosVista"
Cohesion: 0.40
Nodes (6): construirHallazgosVista(), textoEPSS(), textoKEV(), textoPrioridad(), tipoHallazgoTexto(), valorODash()

### Community 162 - "000006_scan_ingestion.up.sql"
Cohesion: 0.47
Nodes (4): idx_scans_host_scanned, idx_watchlist_origin_host, public.scan_sources, public.scans

### Community 163 - "000008_agent_push.up.sql"
Cohesion: 0.33
Nodes (3): idx_scans_agent_id, public.agent_tokens, uq_watchlist_items_label_active

### Community 164 - "remediation.Env extendido y Plan.Context"
Cohesion: 0.47
Nodes (6): Resolución del objetivo contenedor en la TUI, Etiqueta de entorno en la TUI, Plantillas de remediación por entorno, remediation.Env extendido y Plan.Context, Paquete internal/runtimeenv, Remediación consciente del entorno

### Community 165 - "Seguimiento de CVEs por"
Cohesion: 0.33
Nodes (4): Seguimiento de CVEs por etiqueta o alias, Extracción completa de productos CPE, Detalle de CVEs, Cruza contra el catálogo de CVEs

### Community 166 - "Design defaultPath con fallback"
Cohesion: 0.47
Nodes (6): Design: defaultPath con fallback, Design: Module path github.com/fabian/skad, Change: rename-project-to-skad, Ruta scans.db nueva con fallback a la vieja, Module path github.com/fabian/skad, Rename verification tasks

### Community 167 - "siem-delivery Specification"
Cohesion: 0.47
Nodes (6): Resumen diario, Campos comunes del evento, Entrega por syslog, Entrega por webhook, Outbox y dedupe por canal, siem-delivery Specification

### Community 168 - "gen-demo-catalog.sh"
Cohesion: 0.40
Nodes (5): installed_any, installed_exact, installed_plain, installed_version(), gen-demo-catalog.sh script

### Community 169 - "seed.sql"
Cohesion: 0.60
Nodes (4): demo_cves, demo_meta, idx_demo_cves_product, idx_demo_cves_status

### Community 170 - "Run"
Cohesion: 0.40
Nodes (3): ExecRunner, retryTimeoutRunner, isTimeoutError()

### Community 171 - "Matching explicable exact vendor"
Cohesion: 0.40
Nodes (5): Matching explicable exact, vendor y alias, Historial F2 watchlist y matching, Límites del panel, Límites conocidos del sistema, Problemas comunes y soluciones

### Community 172 - "000002_categorias.up.sql"
Cohesion: 0.60
Nodes (3): idx_noticias_hn_fecha_id, idx_noticias_hn_fuente, public.noticias_categorias

### Community 173 - "000003_cves_indexes.up.sql"
Cohesion: 0.60
Nodes (3): idx_cves_fecha_id, idx_cves_producto, idx_cves_severidad

### Community 177 - "Entorno de ejecución host"
Cohesion: 0.40
Nodes (5): runtimeenv.Detect, Entorno de ejecución host o contenedor, runtimeenv.ForceHost, Etiqueta de entorno en la pantalla de triage, internal/runtimeenv (Detect y ForceHost)

### Community 178 - "Índices y subquery correlacionada"
Cohesion: 0.40
Nodes (4): Migración 000004_cursor_indexes, Capacidad api-contract (propuesta P0), Requisito: Índices alineados al orden keyset, Plan de tareas P0 API correctness

### Community 179 - "Lectura de paquetes Arch"
Cohesion: 0.40
Nodes (4): PackageBackend, Backend Arch con pacman (propuesta), Dueños de rutas Arch, Lectura de paquetes Arch

### Community 180 - "Detección de familia spec"
Cohesion: 0.40
Nodes (3): Capability distro-discovery, Detección de familia (propuesta), Detección de familia (spec)

### Community 181 - "Observabilidad de la familia"
Cohesion: 0.40
Nodes (4): Modificación de inventory-tui, Observabilidad de la familia y backend, Layout de inventario, Expone el inventario por CLI

### Community 182 - "Outbox y dedupe por"
Cohesion: 0.40
Nodes (4): Capability siem-delivery, Outbox SQLite (propuesta), Eventos concurrentes en un canal, Outbox y dedupe por canal

### Community 186 - "Ping escaneando icon"
Cohesion: 0.67
Nodes (4): Ping escaneando icon, Gray rounded device body with face, Teal scanning frame brackets, Bottom status indicator bars (teal and gray)

### Community 187 - "Plantilla de detalle de"
Cohesion: 0.50
Nodes (4): Plantilla de detalle de máquina, Listado de máquinas escaneadas, Lista de escaneos por host del panel, Barra lateral Tu stack (watchlist)

### Community 189 - "000012_panel_findings_triage_seen.up.sql"
Cohesion: 0.67
Nodes (3): idx_triage_states_host, public.host_status, public.triage_states

### Community 191 - "Propuesta panel local de"
Cohesion: 0.50
Nodes (3): Propuesta panel local de watchlist y CVEs (F3), Validación runtime-config del panel (SERVER_BIND, PANEL_SINCE, TZ), Plan de tareas panel local

### Community 193 - "Catálogo según familia spec"
Cohesion: 0.50
Nodes (3): Catálogo según familia (propuesta), Catálogo según familia (spec), Cruza contra el catálogo de CVEs

### Community 194 - "Modo watch con ciclos"
Cohesion: 0.50
Nodes (3): Capability continuous-watch, tui watch (propuesta), Modo watch con ciclos periódicos

### Community 195 - "Descarte seguro de la"
Cohesion: 0.50
Nodes (3): Descarte seguro de la encuesta (UX-06), Requisito: encuesta de inicio WATCHLIST, Tarea: títulos coherentes y encuesta segura

### Community 196 - "Ping en alerta SVG"
Cohesion: 1.00
Nodes (3): Ping en alerta (SVG brand icon), Alert state visual encoding, Ping brand mascot

### Community 197 - "Ping Mascot"
Cohesion: 1.00
Nodes (3): Ping Mascot, Ping Scanning State, Ping escaneando (brand SVG illustration)

### Community 198 - "Ping al día SVG"
Cohesion: 0.67
Nodes (3): Checkmark accent, Ping al día, Ping al día SVG icon

### Community 199 - "Mascota SVG por estado"
Cohesion: 0.67
Nodes (3): Mascota SVG por estado, Resumen y barra de severidades del panel, Página de sincronización con autorecarga

### Community 200 - "candidateMatchesService"
Cohesion: 0.67
Nodes (3): candidateMatchesService(), candidatePort(), parsePortToken()

### Community 203 - "Una opinión por fuente"
Cohesion: 0.67
Nodes (3): Detección por versión exacta con Trivy, Marcas de explotación con KEV y EPSS, Una opinión por fuente

## Knowledge Gaps
- **304 isolated node(s):** `github.com/fabian/skad`, `installed_exact`, `installed_plain`, `installed_any`, `Corchetes teal flanqueantes` (+299 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 551 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **116 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Model` connect `Modelo TUI principal` to `Inventario y utilidades Go`, `Almacenamiento y contexto`, `Enriquecimiento CVE y EPSS`, `Voz de noticias`, `Interacción TUI`, `Planes de remediación`, `Mascota Ping`, `Contexto y tests TUI`, `Watchlist TUI`, `Detalle CVE en TUI`, `Encuesta de onboarding`, `Cálculo de prioridad`, `Cliente HTTP con caché`, `Comparación de escaneos`, `Revisión de inventario`, `Contexto externo TUI`, `Detección de entorno runtime`, `Estado de triage`, `runTUI`, `footerItems`, `Service`?**
  _High betweenness centrality (0.099) - this node is a cross-community bridge._
- **What connects `github.com/fabian/skad`, `installed_exact`, `installed_plain` to the rest of the system?**
  _304 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Inventario y utilidades Go` be split into smaller, more focused modules?**
  _Cohesion score 0.05169423410465756 - nodes in this community are weakly interconnected._
- **Why does `resources` connect `Mascota Ping` to `Inventario y utilidades Go`, `sync.Mutex`, `Modelo TUI principal`, `Carga de bundles`?**
  _High betweenness centrality (0.008) - this node is a cross-community bridge._
- **Should `Pruebas de inventario SSH` be split into smaller, more focused modules?**
  _Cohesion score 0.026510212950890916 - nodes in this community are weakly interconnected._
- **Why does `JSONStore` connect `Almacenamiento y contexto` to `Inventario y utilidades Go`, `Pruebas de inventario SSH`, `Store`?**
  _High betweenness centrality (0.008) - this node is a cross-community bridge._
- **Should `Tests del panel web` be split into smaller, more focused modules?**
  _Cohesion score 0.046606529209621994 - nodes in this community are weakly interconnected._