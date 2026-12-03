-- Enriquecimiento de CVEs y esquema base de la watchlist/panel.
-- Aditiva e idempotente: se puede aplicar sobre 000004 sin perder datos.

ALTER TABLE public.cves
    ADD COLUMN IF NOT EXISTS vendor      text,
    ADD COLUMN IF NOT EXISTS product     text,
    ADD COLUMN IF NOT EXISTS cvss_score  numeric(3,1),
    ADD COLUMN IF NOT EXISTS cvss_vector text,
    ADD COLUMN IF NOT EXISTS updated_at  timestamptz NOT NULL DEFAULT now();

-- Compatibilidad con datos viejos: el primer producto queda disponible para
-- el matching aunque todavía no se haya corrido el backfill por NVD.
UPDATE public.cves
SET product = regexp_replace(lower(btrim(producto)), '\s+', ' ', 'g')
WHERE product IS NULL AND producto IS NOT NULL AND btrim(producto) <> '';

CREATE TABLE IF NOT EXISTS public.cve_products (
    cve_id  text NOT NULL REFERENCES public.cves(cve_id) ON DELETE CASCADE,
    vendor  text NOT NULL,
    product text NOT NULL,
    cpe     text,
    PRIMARY KEY (cve_id, vendor, product)
);

CREATE TABLE IF NOT EXISTS public.watchlist_items (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    label      text NOT NULL UNIQUE,
    vendor     text,
    product    text,
    match_mode text NOT NULL CHECK (match_mode IN ('exact', 'vendor', 'alias')),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (btrim(label) <> ''),
    CHECK (
        (match_mode = 'exact'  AND vendor IS NOT NULL AND product IS NOT NULL) OR
        (match_mode = 'vendor' AND vendor IS NOT NULL) OR
        (match_mode = 'alias')
    )
);

CREATE TABLE IF NOT EXISTS public.watchlist_aliases (
    watchlist_item_id uuid NOT NULL REFERENCES public.watchlist_items(id) ON DELETE CASCADE,
    alias             text NOT NULL,
    PRIMARY KEY (watchlist_item_id, alias),
    CHECK (btrim(alias) <> '')
);

-- Fuente de frescura del panel (P4): una fila por corrida de sync.
CREATE TABLE IF NOT EXISTS public.sync_runs (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind        text NOT NULL,
    started_at  timestamptz NOT NULL,
    finished_at timestamptz,
    status      text NOT NULL CHECK (status IN ('ok', 'error')),
    items       integer NOT NULL DEFAULT 0,
    error       text
);

CREATE INDEX IF NOT EXISTS idx_cve_products_vendor_product
    ON public.cve_products (vendor, product);
CREATE INDEX IF NOT EXISTS idx_cve_products_product
    ON public.cve_products (product);
CREATE INDEX IF NOT EXISTS idx_watchlist_aliases_alias
    ON public.watchlist_aliases (alias);
CREATE INDEX IF NOT EXISTS idx_sync_runs_kind_started
    ON public.sync_runs (kind, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_cves_severidad_fecha
    ON public.cves (severidad, fecha_publicacion DESC NULLS LAST, id DESC);
CREATE INDEX IF NOT EXISTS idx_cves_backfill
    ON public.cves (cve_id)
    WHERE vendor IS NULL AND product IS NULL;
