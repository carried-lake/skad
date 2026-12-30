#!/usr/bin/env bash
# Genera un backup custom verificado de Postgres/Supabase con retención.
set -euo pipefail
umask 077

BACKUP_DIR="${BACKUP_DIR:-./backups}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-7}"

if [ -z "${DATABASE_URL:-}" ]; then
  echo "backup-db: DATABASE_URL no está definida" >&2
  exit 1
fi
if ! [[ "$RETENTION_DAYS" =~ ^[1-9][0-9]*$ ]]; then
  echo "backup-db: BACKUP_RETENTION_DAYS debe ser un entero positivo" >&2
  exit 1
fi
if ! command -v pg_dump >/dev/null 2>&1 || ! command -v pg_restore >/dev/null 2>&1; then
  echo "backup-db: se requieren pg_dump y pg_restore en el PATH" >&2
  exit 1
fi

mkdir -p "$BACKUP_DIR"

tmp=""
errfile=""
limpiar() {
  if [ -n "$tmp" ] && [ -f "$tmp" ]; then
    rm -f "$tmp"
  fi
  if [ -n "$errfile" ] && [ -f "$errfile" ]; then
    rm -f "$errfile"
  fi
}
trap limpiar EXIT

tmp="$(mktemp "$BACKUP_DIR/.skad-backup-XXXXXX")"
errfile="$(mktemp "$BACKUP_DIR/.skad-error-XXXXXX")"

code=0
pg_dump --format=custom --no-owner --no-privileges --file="$tmp" "$DATABASE_URL" \
  >/dev/null 2>"$errfile" || code=$?
if [ "$code" -ne 0 ]; then
  echo "backup-db: pg_dump falló (código $code)" >&2
  exit 1
fi

code=0
pg_restore --list "$tmp" >/dev/null 2>"$errfile" || code=$?
if [ "$code" -ne 0 ]; then
  echo "backup-db: la verificación del dump falló (código $code)" >&2
  exit 1
fi

chmod 600 "$tmp"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
destino="$BACKUP_DIR/skad-$stamp.dump"
mv "$tmp" "$destino"
tmp=""

find "$BACKUP_DIR" -maxdepth 1 -type f -name 'skad-*.dump' \
  -mmin +"$((RETENTION_DAYS * 1440))" -delete

echo "Backup creado: $destino"
