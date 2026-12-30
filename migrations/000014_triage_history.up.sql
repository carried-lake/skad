-- Historial append-only de altas y cambios de triage por host.
-- Aditiva e idempotente sobre 000013.

CREATE TABLE IF NOT EXISTS public.triage_history (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host        text NOT NULL CHECK (host ~ '^[A-Za-z0-9._-]+$'),
    key         text NOT NULL,
    from_state  text,
    to_state    text NOT NULL CHECK (to_state IN ('nuevo', 'en_revision', 'mitigado', 'riesgo_aceptado')),
    note        text NOT NULL DEFAULT '',
    changed_at  timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_triage_history_received
    ON public.triage_history (received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_triage_history_host_received
    ON public.triage_history (host, received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_scans_received
    ON public.scans (received_at DESC, id DESC);
