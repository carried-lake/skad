CREATE INDEX IF NOT EXISTS idx_cves_fecha_id
    ON public.cves (fecha_publicacion DESC NULLS LAST, id);

CREATE INDEX IF NOT EXISTS idx_cves_severidad
    ON public.cves (severidad);

CREATE INDEX IF NOT EXISTS idx_cves_producto
    ON public.cves (producto);
