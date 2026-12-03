-- Restaura el orden histórico de los índices de cursor (id ASC).
DROP INDEX IF EXISTS public.idx_cves_fecha_id;
CREATE INDEX idx_cves_fecha_id
    ON public.cves (fecha_publicacion DESC NULLS LAST, id);

DROP INDEX IF EXISTS public.idx_noticias_hn_fecha_id;
CREATE INDEX idx_noticias_hn_fecha_id
    ON public.noticias_hn (fecha_publicacion DESC NULLS LAST, id);
