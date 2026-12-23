-- Hallazgos CVE del último escaneo por host.
-- Aditiva e idempotente sobre 000010.

CREATE TABLE IF NOT EXISTS public.findings (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host          text NOT NULL CHECK (host ~ '^[A-Za-z0-9._-]+$'),
    scan_id       bigint NOT NULL REFERENCES public.scans(id) ON DELETE CASCADE,
    key           text NOT NULL,
    cve_id        text NOT NULL,
    service       text NOT NULL,
    version       text NOT NULL,
    fixed_version text,
    severity      text NOT NULL,
    evidence      text NOT NULL,
    source        text,
    UNIQUE (host, key)
);

CREATE INDEX IF NOT EXISTS idx_findings_host ON public.findings (host);
