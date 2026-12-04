-- Seed mínimo de F2: PHP, Apache HTTP Server y PostgreSQL.
-- Idempotente: se aplica con `psql -f migrations/seed_watchlist.sql` las veces
-- que haga falta sobre una base con las migraciones al día.

INSERT INTO public.watchlist_items (label, vendor, product, match_mode) VALUES
    ('php', 'php', 'php', 'exact'),
    ('apache http server', 'apache', 'http_server', 'exact'),
    ('postgresql', 'postgresql', 'postgresql', 'exact')
ON CONFLICT (label) DO NOTHING;

INSERT INTO public.watchlist_aliases (watchlist_item_id, alias)
SELECT i.id, a.alias
FROM (VALUES
    ('php', 'php8'),
    ('php', 'php-fpm'),
    ('php', 'php7'),
    ('apache http server', 'httpd'),
    ('apache http server', 'apache2'),
    ('postgresql', 'postgres'),
    ('postgresql', 'postgresql-server')
) AS a(label, alias)
JOIN public.watchlist_items i ON i.label = a.label
ON CONFLICT DO NOTHING;
