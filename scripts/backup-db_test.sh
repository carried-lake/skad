#!/usr/bin/env bash
# Pruebas de backup-db.sh con stubs de pg_dump/pg_restore (sin Postgres real).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/scripts/backup-db.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

STUBS="$WORK/stubs"
mkdir -p "$STUBS"

cat >"$STUBS/pg_dump" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${FAKE_PG_DUMP_FAIL:-0}" = "1" ]; then
  echo "pg_dump error con password supersecreta" >&2
  exit 1
fi
out=""
for arg in "$@"; do
  case "$arg" in
    --file=*) out="${arg#--file=}" ;;
  esac
done
if [ -z "$out" ]; then
  echo "pg_dump stub sin --file" >&2
  exit 2
fi
printf 'fake-dump' >"$out"
EOF

cat >"$STUBS/pg_restore" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${FAKE_PG_RESTORE_FAIL:-0}" = "1" ]; then
  echo "pg_restore error con password supersecreta" >&2
  exit 1
fi
exit 0
EOF

chmod +x "$STUBS/pg_dump" "$STUBS/pg_restore"

SECRET_URL="postgresql://user:supersecreta@db.invalid:5432/skad"
fallo() {
  echo "FALLO: $*" >&2
  exit 1
}

# 1. Backup exitoso: archivo 0600, sin temporales, sin filtrar la URL.
DIR1="$WORK/exito"
SALIDA1="$(PATH="$STUBS:$PATH" DATABASE_URL="$SECRET_URL" BACKUP_DIR="$DIR1" \
  bash "$SCRIPT" 2>&1)" || fallo "backup exitoso devolvió error: $SALIDA1"
mapfile -t DUMPS < <(find "$DIR1" -maxdepth 1 -type f -name 'skad-*.dump')
[ "${#DUMPS[@]}" -eq 1 ] || fallo "se esperaba un dump, hay ${#DUMPS[@]}"
[ "$(stat -c %a "${DUMPS[0]}")" = "600" ] || fallo "permisos del dump incorrectos"
[ -z "$(find "$DIR1" -maxdepth 1 -type f ! -name 'skad-*.dump')" ] || fallo "quedaron temporales"
case "$SALIDA1" in *supersecreta*) fallo "la salida filtró la contraseña" ;; esac

# 2. Verificación fallida: conserva backup previo, no deja temporales ni filtra secreto.
DIR2="$WORK/verificacion"
mkdir -p "$DIR2"
PREVIO="$DIR2/skad-20261229T000000Z.dump"
printf 'anterior' >"$PREVIO"
SALIDA2="$(PATH="$STUBS:$PATH" FAKE_PG_RESTORE_FAIL=1 DATABASE_URL="$SECRET_URL" \
  BACKUP_DIR="$DIR2" bash "$SCRIPT" 2>&1)" && fallo "verificación fallida debía salir distinto de cero"
[ -f "$PREVIO" ] || fallo "se perdió el backup previo"
[ "$(find "$DIR2" -maxdepth 1 -type f -name 'skad-*.dump' | wc -l)" -eq 1 ] || fallo "se publicó un dump inválido"
[ -z "$(find "$DIR2" -maxdepth 1 -type f ! -name 'skad-*.dump')" ] || fallo "quedaron temporales tras fallo"
case "$SALIDA2" in *supersecreta*) fallo "el fallo filtró la contraseña" ;; esac

# 3. Fallo de pg_dump tampoco filtra la URL ni deja temporales.
DIR3="$WORK/dump-falla"
SALIDA3="$(PATH="$STUBS:$PATH" FAKE_PG_DUMP_FAIL=1 DATABASE_URL="$SECRET_URL" \
  BACKUP_DIR="$DIR3" bash "$SCRIPT" 2>&1)" && fallo "pg_dump fallido debía salir distinto de cero"
case "$SALIDA3" in *supersecreta*) fallo "pg_dump fallido filtró la contraseña" ;; esac
[ -z "$(find "$DIR3" -maxdepth 1 -type f)" ] || fallo "quedaron archivos tras pg_dump fallido"

# 4. Retención: borra vencidos y conserva recientes y el nuevo.
DIR4="$WORK/retencion"
mkdir -p "$DIR4"
VIEJO="$DIR4/skad-20200101T000000Z.dump"
RECIENTE="$DIR4/skad-20261229T000000Z.dump"
NO_DUMP="$DIR4/otro.txt"
printf 'viejo' >"$VIEJO"
printf 'reciente' >"$RECIENTE"
printf 'no tocar' >"$NO_DUMP"
touch -d '10 days ago' "$VIEJO"
touch -d '1 day ago' "$RECIENTE"
touch -d '40 days ago' "$NO_DUMP"
PATH="$STUBS:$PATH" DATABASE_URL="$SECRET_URL" BACKUP_DIR="$DIR4" \
  BACKUP_RETENTION_DAYS=7 bash "$SCRIPT" >/dev/null
[ ! -e "$VIEJO" ] || fallo "el dump vencido no se eliminó"
[ -f "$RECIENTE" ] || fallo "se eliminó un dump reciente"
[ -f "$NO_DUMP" ] || fallo "se tocó un archivo ajeno"
[ "$(find "$DIR4" -maxdepth 1 -type f -name 'skad-*.dump' | wc -l)" -eq 2 ] || fallo "cantidad de dumps tras retención incorrecta"

echo "backup-db_test: OK"
