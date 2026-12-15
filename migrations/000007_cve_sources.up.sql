-- Procedencia de metadatos de CVE por fuente.
-- Aditiva e idempotente sobre 000006.

ALTER TABLE public.cves
    ADD COLUMN IF NOT EXISTS source            text NOT NULL DEFAULT 'nvd',
    ADD COLUMN IF NOT EXISTS source_updated_at timestamptz,
    ADD COLUMN IF NOT EXISTS provenance        jsonb NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS public.cve_source_attempts (
    cve_id     text NOT NULL REFERENCES public.cves(cve_id) ON DELETE CASCADE,
    source     text NOT NULL,
    fetched_at timestamptz NOT NULL,
    status     text NOT NULL,
    fields     jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (cve_id, source)
);

CREATE INDEX IF NOT EXISTS idx_cve_source_attempts_fetched_at
    ON public.cve_source_attempts (fetched_at DESC);
