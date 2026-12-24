-- Acelera la búsqueda en lote de hallazgos por CVE normalizado.
-- Aditiva e idempotente sobre 000012.

CREATE INDEX IF NOT EXISTS idx_findings_cve_lower_host_scan
    ON public.findings (lower(cve_id), host, scan_id);
