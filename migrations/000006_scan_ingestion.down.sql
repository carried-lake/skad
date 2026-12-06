-- Revierte 000006_scan_ingestion: elimina solo lo agregado por la migración.

DROP INDEX IF EXISTS public.idx_watchlist_origin_host;
DROP INDEX IF EXISTS public.idx_scans_host_scanned;
DROP TABLE IF EXISTS public.scan_sources;
DROP TABLE IF EXISTS public.scans;

ALTER TABLE public.watchlist_items
    DROP CONSTRAINT IF EXISTS watchlist_items_scan_host_check,
    DROP CONSTRAINT IF EXISTS watchlist_items_origin_check,
    DROP COLUMN IF EXISTS host,
    DROP COLUMN IF EXISTS origin;
