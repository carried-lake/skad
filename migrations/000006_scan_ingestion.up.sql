-- Ingestión de escaneos: origen/host en la watchlist y tablas de escaneos.
-- Aditiva e idempotente: se puede aplicar sobre 000005 sin perder datos.

ALTER TABLE public.watchlist_items
    ADD COLUMN IF NOT EXISTS origin text NOT NULL DEFAULT 'manual',
    ADD COLUMN IF NOT EXISTS host   text;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'watchlist_items_origin_check'
          AND conrelid = 'public.watchlist_items'::regclass
    ) THEN
        ALTER TABLE public.watchlist_items
            ADD CONSTRAINT watchlist_items_origin_check
            CHECK (origin IN ('manual', 'scan'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'watchlist_items_scan_host_check'
          AND conrelid = 'public.watchlist_items'::regclass
    ) THEN
        ALTER TABLE public.watchlist_items
            ADD CONSTRAINT watchlist_items_scan_host_check
            CHECK ((origin = 'manual' AND host IS NULL)
                OR (origin = 'scan' AND host IS NOT NULL));
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS public.scans (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host             text NOT NULL CHECK (host ~ '^[A-Za-z0-9._-]+$'),
    scanned_at       timestamptz NOT NULL,
    received_at      timestamptz NOT NULL DEFAULT now(),
    contract_version integer NOT NULL,
    services         integer NOT NULL,
    mapped           integer NOT NULL,
    unmapped         integer NOT NULL,
    payload          jsonb NOT NULL
);

CREATE TABLE IF NOT EXISTS public.scan_sources (
    scan_id    bigint NOT NULL REFERENCES public.scans(id) ON DELETE CASCADE,
    name       text NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (scan_id, name)
);

CREATE INDEX IF NOT EXISTS idx_scans_host_scanned
    ON public.scans (host, scanned_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_watchlist_origin_host
    ON public.watchlist_items (origin, host);
