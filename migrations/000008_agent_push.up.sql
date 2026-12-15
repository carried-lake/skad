-- Push de agentes: identidad de escaneo, tokens por agente y soft-delete.
-- Aditiva e idempotente sobre 000007.

ALTER TABLE public.scans
    ADD COLUMN IF NOT EXISTS agent_id text;

CREATE INDEX IF NOT EXISTS idx_scans_agent_id
    ON public.scans (agent_id)
    WHERE agent_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.agent_tokens (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    host       text NOT NULL CHECK (host ~ '^[A-Za-z0-9._-]+$'),
    token_hash text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

ALTER TABLE public.watchlist_items
    ADD COLUMN IF NOT EXISTS deleted_at timestamptz;

DO $$
DECLARE
    restriccion record;
BEGIN
    FOR restriccion IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'public.watchlist_items'::regclass
          AND contype = 'u'
          AND array_length(conkey, 1) = 1
          AND conkey[1] = (
              SELECT attnum FROM pg_attribute
              WHERE attrelid = 'public.watchlist_items'::regclass
                AND attname = 'label'
          )
    LOOP
        EXECUTE format('ALTER TABLE public.watchlist_items DROP CONSTRAINT %I',
            restriccion.conname);
    END LOOP;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_watchlist_items_label_active
    ON public.watchlist_items (label)
    WHERE deleted_at IS NULL;
