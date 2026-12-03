-- Revierte 000005_watchlist_panel: elimina las tablas nuevas y las columnas
-- de enriquecimiento, conservando cves.producto y el resto del esquema.

DROP TABLE IF EXISTS public.watchlist_aliases;
DROP TABLE IF EXISTS public.watchlist_items;
DROP TABLE IF EXISTS public.cve_products;
DROP TABLE IF EXISTS public.sync_runs;

DROP INDEX IF EXISTS public.idx_cves_backfill;
DROP INDEX IF EXISTS public.idx_cves_severidad_fecha;
DROP INDEX IF EXISTS public.idx_sync_runs_kind_started;
DROP INDEX IF EXISTS public.idx_watchlist_aliases_alias;
DROP INDEX IF EXISTS public.idx_cve_products_product;
DROP INDEX IF EXISTS public.idx_cve_products_vendor_product;

ALTER TABLE public.cves
    DROP COLUMN IF EXISTS updated_at,
    DROP COLUMN IF EXISTS cvss_vector,
    DROP COLUMN IF EXISTS cvss_score,
    DROP COLUMN IF EXISTS product,
    DROP COLUMN IF EXISTS vendor;
