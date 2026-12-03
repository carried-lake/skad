-- El keyset ordena por fecha DESC NULLS LAST y desempata por id DESC.
-- El índice anterior terminaba en id ASC, así que Postgres necesitaba un Sort
-- adicional para el desempate. Se reemplaza por el orden real de la query.
DROP INDEX IF EXISTS public.idx_noticias_hn_fecha_id;
CREATE INDEX idx_noticias_hn_fecha_id
    ON public.noticias_hn (fecha_publicacion DESC NULLS LAST, id DESC);

DROP INDEX IF EXISTS public.idx_cves_fecha_id;
CREATE INDEX idx_cves_fecha_id
    ON public.cves (fecha_publicacion DESC NULLS LAST, id DESC);
