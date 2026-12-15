-- Revierte 000008_agent_push: quita columnas, tabla e índice nuevo y restaura
-- la unicidad global de watchlist_items.label.

DROP INDEX IF EXISTS public.uq_watchlist_items_label_active;
DELETE FROM public.watchlist_items WHERE deleted_at IS NOT NULL;

ALTER TABLE public.watchlist_items
    DROP COLUMN IF EXISTS deleted_at;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.watchlist_items'::regclass
          AND conname = 'watchlist_items_label_key'
    ) THEN
        ALTER TABLE public.watchlist_items
            ADD CONSTRAINT watchlist_items_label_key UNIQUE (label);
    END IF;
END
$$;

DROP TABLE IF EXISTS public.agent_tokens;
DROP INDEX IF EXISTS public.idx_scans_agent_id;

ALTER TABLE public.scans
    DROP COLUMN IF EXISTS agent_id;
