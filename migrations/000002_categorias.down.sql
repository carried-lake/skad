-- ADVERTENCIA: restaura 'tipo' con una sola categoria (se pierde la multiplicidad).
ALTER TABLE public.noticias_hn ADD COLUMN tipo text NOT NULL DEFAULT 'story'::text;

UPDATE public.noticias_hn n
SET tipo = c.categoria
FROM (
    SELECT DISTINCT ON (hn_id) hn_id, categoria
    FROM public.noticias_categorias
    ORDER BY hn_id, categoria
) c
WHERE c.hn_id = n.hn_id;

DROP INDEX IF EXISTS idx_noticias_hn_fuente;
DROP INDEX IF EXISTS idx_noticias_hn_fecha_id;
DROP TABLE IF EXISTS public.noticias_categorias;
