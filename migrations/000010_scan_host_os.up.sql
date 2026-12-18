-- Metadatos de SO por escaneo para la vista de máquinas.
-- Aditiva e idempotente sobre 000009.

ALTER TABLE public.scans
    ADD COLUMN IF NOT EXISTS distro           text,
    ADD COLUMN IF NOT EXISTS os_name          text,
    ADD COLUMN IF NOT EXISTS os_version       text,
    ADD COLUMN IF NOT EXISTS os_build         text,
    ADD COLUMN IF NOT EXISTS os_architecture  text,
    ADD COLUMN IF NOT EXISTS package_backend  text,
    ADD COLUMN IF NOT EXISTS package_source   text;
