CREATE TABLE public.noticias_categorias (
    hn_id     bigint NOT NULL REFERENCES public.noticias_hn(hn_id) ON DELETE CASCADE,
    categoria text   NOT NULL,
    CONSTRAINT noticias_categorias_pkey PRIMARY KEY (hn_id, categoria)
);

-- Solo las categorias reales del sync; 'story' es el default, no una categoria.
INSERT INTO public.noticias_categorias (hn_id, categoria)
SELECT hn_id, tipo
FROM public.noticias_hn
WHERE tipo IN ('top', 'new', 'best')
ON CONFLICT (hn_id, categoria) DO NOTHING;

ALTER TABLE public.noticias_hn DROP COLUMN tipo;

CREATE INDEX IF NOT EXISTS idx_noticias_hn_fecha_id
    ON public.noticias_hn (fecha_publicacion DESC NULLS LAST, id);

CREATE INDEX IF NOT EXISTS idx_noticias_hn_fuente
    ON public.noticias_hn (fuente);
