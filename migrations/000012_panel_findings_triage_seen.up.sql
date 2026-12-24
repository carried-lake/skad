-- Hallazgos enriquecidos, triage reflejado y último contacto por host.
-- Aditiva e idempotente sobre 000011.

ALTER TABLE public.findings
    ADD COLUMN IF NOT EXISTS kind             text NOT NULL DEFAULT 'cve',
    ADD COLUMN IF NOT EXISTS priority         text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS exposed          boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS kev              boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS kev_added        text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS epss             numeric(5,4),
    ADD COLUMN IF NOT EXISTS epss_percentile  numeric(5,4);

ALTER TABLE public.findings
    ALTER COLUMN cve_id DROP NOT NULL,
    ALTER COLUMN version DROP NOT NULL;

CREATE TABLE IF NOT EXISTS public.triage_states (
    host       text NOT NULL CHECK (host ~ '^[A-Za-z0-9._-]+$'),
    key        text NOT NULL,
    state      text NOT NULL CHECK (state IN ('nuevo', 'en_revision', 'mitigado', 'riesgo_aceptado')),
    note       text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (host, key)
);

CREATE INDEX IF NOT EXISTS idx_triage_states_host
    ON public.triage_states (host);

CREATE TABLE IF NOT EXISTS public.host_status (
    host      text PRIMARY KEY CHECK (host ~ '^[A-Za-z0-9._-]+$'),
    last_seen timestamptz NOT NULL
);

INSERT INTO public.host_status (host, last_seen)
SELECT host, max(received_at)
FROM public.scans
GROUP BY host
ON CONFLICT (host) DO UPDATE
SET last_seen = GREATEST(public.host_status.last_seen, EXCLUDED.last_seen);
