CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS public.noticias_hn (
    id                uuid NOT NULL DEFAULT gen_random_uuid(),
    hn_id             bigint NOT NULL UNIQUE,
    tipo              text NOT NULL DEFAULT 'story'::text,
    titulo            text,
    url               text,
    contenido         text,
    autor             text,
    puntuacion        integer,
    fuente            text NOT NULL DEFAULT 'Hacker News'::text,
    fecha_publicacion timestamptz,
    creado_en         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT noticias_hn_pkey PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS public.cves (
    id                uuid NOT NULL DEFAULT gen_random_uuid(),
    cve_id            text NOT NULL UNIQUE,
    descripcion       text,
    severidad         text,
    producto          text,
    fecha_publicacion timestamptz,
    creado_en         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cves_pkey PRIMARY KEY (id)
);
