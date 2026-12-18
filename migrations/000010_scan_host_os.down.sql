ALTER TABLE public.scans
    DROP COLUMN IF EXISTS distro,
    DROP COLUMN IF EXISTS os_name,
    DROP COLUMN IF EXISTS os_version,
    DROP COLUMN IF EXISTS os_build,
    DROP COLUMN IF EXISTS os_architecture,
    DROP COLUMN IF EXISTS package_backend,
    DROP COLUMN IF EXISTS package_source;
