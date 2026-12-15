DROP TABLE IF EXISTS public.cve_source_attempts;

ALTER TABLE public.cves
    DROP COLUMN IF EXISTS provenance,
    DROP COLUMN IF EXISTS source_updated_at,
    DROP COLUMN IF EXISTS source;
