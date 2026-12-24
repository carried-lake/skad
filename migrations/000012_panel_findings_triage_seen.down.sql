-- Revierte 000012. Las filas de exposición proyectadas se pierden: el próximo
-- escaneo las recrea; los escaneos y el resto de la watchlist se conservan.

DELETE FROM public.findings
WHERE kind <> 'cve' OR cve_id IS NULL OR version IS NULL;

ALTER TABLE public.findings
    ALTER COLUMN cve_id SET NOT NULL,
    ALTER COLUMN version SET NOT NULL,
    DROP COLUMN IF EXISTS kind,
    DROP COLUMN IF EXISTS priority,
    DROP COLUMN IF EXISTS exposed,
    DROP COLUMN IF EXISTS kev,
    DROP COLUMN IF EXISTS kev_added,
    DROP COLUMN IF EXISTS epss,
    DROP COLUMN IF EXISTS epss_percentile;

DROP TABLE IF EXISTS public.triage_states;
DROP TABLE IF EXISTS public.host_status;
