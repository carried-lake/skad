-- Revierte solo lo agregado por 000014.

DROP INDEX IF EXISTS public.idx_scans_received;
DROP INDEX IF EXISTS public.idx_triage_history_host_received;
DROP INDEX IF EXISTS public.idx_triage_history_received;
DROP TABLE IF EXISTS public.triage_history;
