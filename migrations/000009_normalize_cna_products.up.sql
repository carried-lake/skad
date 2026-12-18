-- Normaliza vendor/product de CNA affected (sin CPE) al naming canónico de CPE.
-- Elimina primero duplicados que chocarían con la PK compuesta.

DELETE FROM public.cve_products cp
USING public.cve_products nuevo
WHERE COALESCE(btrim(cp.cpe), '') = '' AND (
    (cp.vendor = 'php group' AND nuevo.cve_id = cp.cve_id
        AND nuevo.vendor = 'php' AND nuevo.product = cp.product)
    OR (cp.vendor = 'apache software foundation'
        AND cp.product = 'apache http server'
        AND nuevo.cve_id = cp.cve_id
        AND nuevo.vendor = 'apache' AND nuevo.product = 'http_server')
    OR (cp.vendor = 'apache software foundation'
        AND cp.product <> 'apache http server'
        AND nuevo.cve_id = cp.cve_id
        AND nuevo.vendor = 'apache' AND nuevo.product = cp.product)
    OR (cp.vendor = 'linux' AND cp.product = 'linux'
        AND nuevo.cve_id = cp.cve_id
        AND nuevo.vendor = 'linux' AND nuevo.product = 'linux_kernel')
    OR (cp.vendor = 'postgresql' AND cp.product = 'postgresql server'
        AND nuevo.cve_id = cp.cve_id
        AND nuevo.vendor = 'postgresql' AND nuevo.product = 'postgresql')
);

UPDATE public.cve_products SET vendor = 'php'
WHERE COALESCE(btrim(cpe), '') = '' AND vendor = 'php group';

UPDATE public.cve_products SET product = 'http_server'
WHERE COALESCE(btrim(cpe), '') = '' AND vendor = 'apache software foundation'
  AND product = 'apache http server';

UPDATE public.cve_products SET vendor = 'apache'
WHERE COALESCE(btrim(cpe), '') = '' AND vendor = 'apache software foundation';

UPDATE public.cve_products SET product = 'linux_kernel'
WHERE COALESCE(btrim(cpe), '') = '' AND vendor = 'linux' AND product = 'linux';

UPDATE public.cve_products SET product = 'postgresql'
WHERE COALESCE(btrim(cpe), '') = '' AND vendor = 'postgresql' AND product = 'postgresql server';

UPDATE public.cves SET vendor = 'php' WHERE vendor = 'php group';

UPDATE public.cves SET product = 'http_server'
WHERE vendor = 'apache software foundation' AND product = 'apache http server';

UPDATE public.cves SET vendor = 'apache' WHERE vendor = 'apache software foundation';

UPDATE public.cves SET product = 'linux_kernel'
WHERE vendor = 'linux' AND product = 'linux';

UPDATE public.cves SET product = 'postgresql'
WHERE vendor = 'postgresql' AND product = 'postgresql server';
