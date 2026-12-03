#!/usr/bin/env bash
#
# gen-demo-catalog.sh genera demo/catalog.json y demo/seed.sql a partir del
# snapshot del Debian Security Tracker y de los paquetes instalados en esta
# máquina. Solo cataloga los productos marcados con "catalog": true.
#
# Uso:
#   scripts/gen-demo-catalog.sh
#   TRACKER=/ruta/debian-cves.json SNAPSHOT_DATE=2026-12-03 scripts/gen-demo-catalog.sh
#
# Requiere: jq, dpkg-query, dpkg y base64.

set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TRACKER=${TRACKER:-/tmp/opencode/debian-cves.json}
MAPPING=${MAPPING:-$ROOT/demo/mapping.json}
OUT_JSON=${OUT_JSON:-$ROOT/demo/catalog.json}
OUT_SQL=${OUT_SQL:-$ROOT/demo/seed.sql}
SNAPSHOT_DATE=${SNAPSHOT_DATE:-2026-12-03}

for cmd in jq dpkg-query dpkg base64; do
	command -v "$cmd" >/dev/null 2>&1 || {
		echo "error: falta el comando $cmd" >&2
		exit 1
	}
done

[[ -r $TRACKER ]] || {
	echo "error: no se puede leer el tracker: $TRACKER" >&2
	exit 1
}
[[ -r $MAPPING ]] || {
	echo "error: no se puede leer el mapping: $MAPPING" >&2
	exit 1
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Versión instalada por paquete fuente. Para paquetes binarios sin campo
# Source, dpkg-query devuelve cadena vacía y se usa el nombre del binario.
# Algunos binarios proceden de binNMU y declaran "fuente (versión)" con una
# versión upstream distinta (p. ej. las librerías de samba4). Se prefiere el
# binario que se llama igual que la fuente y, si no existe, una fila sin
# paréntesis, que refleja la versión real del paquete fuente.
declare -A installed_exact=()
declare -A installed_plain=()
declare -A installed_any=()

while IFS=$'\t' read -r pkg src ver; do
	raw_src=$src
	src=${src%% *}
	[[ -z $src ]] && src=${pkg%%:*}
	pkg=${pkg%%:*}

	[[ -n ${installed_any[$src]:-} ]] || installed_any[$src]=$ver
	if [[ $raw_src != *" ("* ]]; then
		[[ -n ${installed_plain[$src]:-} ]] || installed_plain[$src]=$ver
	fi
	[[ $pkg == "$src" ]] && installed_exact[$src]=$ver
done < <(dpkg-query -W -f='${Package}\t${Source}\t${Version}\n')

installed_version() {
	local source=$1
	if [[ -n ${installed_exact[$source]:-} ]]; then
		echo "${installed_exact[$source]}"
	elif [[ -n ${installed_plain[$source]:-} ]]; then
		echo "${installed_plain[$source]}"
	elif [[ -n ${installed_any[$source]:-} ]]; then
		echo "${installed_any[$source]}"
	else
		return 1
	fi
}

: >"$tmp/cves.ndjson"
: >"$tmp/products.ndjson"

mapfile -t products < <(jq -r 'to_entries[] | select(.value.catalog == true) | .key' "$MAPPING")

for product in "${products[@]}"; do
	src=""
	ver=""
	while IFS= read -r candidate; do
		if ver=$(installed_version "$candidate"); then
			src=$candidate
			break
		fi
	done < <(jq -r --arg p "$product" '.[$p].sources[]?' "$MAPPING")

	if [[ -z $src ]]; then
		echo "aviso: $product no tiene paquete fuente instalado; se omite" >&2
		continue
	fi
	reviewed=0
	affecting=0

	while IFS=$'\t' read -r cve fixed urgency description_b64; do
		[[ -z $cve ]] && continue

		status=no_afecta
		if dpkg --compare-versions "$ver" lt "$fixed"; then
			status=afecta
			affecting=$((affecting + 1))
		fi

		case "$urgency" in
		high) severity=ALTA ;;
		medium) severity=MEDIA ;;
		low | unimportant) severity=BAJA ;;
		*) severity="sin dato" ;;
		esac

		summary=$(printf '%s' "$description_b64" | base64 -d)

		jq -cn \
			--arg cve "$cve" \
			--arg product "$product" \
			--arg severity "$severity" \
			--arg summary "$summary" \
			--arg fixed "$fixed" \
			--arg status "$status" \
			--arg source "$src" \
			'{cve_id: $cve, product: $product, severity: $severity, summary: $summary,
			  fixed_version: $fixed, status: $status, source: $source}' \
			>>"$tmp/cves.ndjson"

		reviewed=$((reviewed + 1))
	done < <(jq -r --arg src "$src" '
		.[$src] // {} | to_entries[]
		| select(.value.releases.trixie.status == "resolved")
		| (.value.releases.trixie.fixed_version // "") as $fixed
		| select($fixed != "" and $fixed != "0")
		| [.key, $fixed, (.value.releases.trixie.urgency // "not yet assigned"),
		   (.value.description // "" | @base64)]
		| @tsv
	' "$TRACKER")

	jq -cn \
		--arg name "$product" \
		--arg source "$src" \
		--arg installed_version "$ver" \
		--argjson reviewed "$reviewed" \
		--argjson affecting "$affecting" \
		'{name: $name, source: $source, installed_version: $installed_version,
		  reviewed: $reviewed, affecting: $affecting}' \
		>>"$tmp/products.ndjson"
done

jq -s \
	--slurpfile products "$tmp/products.ndjson" \
	--arg snapshot "$SNAPSHOT_DATE" \
	--arg generated "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '
	def cve_year: (.cve_id | capture("^CVE-(?<year>[0-9]{4})-").year | tonumber) // 0;
	{
	  snapshot: $snapshot,
	  generated_at: $generated,
	  products: ($products | sort_by(.name)),
	  cves: (sort_by([cve_year, .cve_id]) | reverse)
	}
' "$tmp/cves.ndjson" >"$OUT_JSON"

cat >"$tmp/sql-values.jq" <<'JQ'
def q: "'" + (tostring | gsub("'"; "''")) + "'";
.cves
| map([.cve_id, .product, .severity, .summary, .fixed_version, .status, .source]
      | map(q) | "  (" + join(", ") + ")")
| join(",\n")
JQ

values=$(jq -r -f "$tmp/sql-values.jq" "$OUT_JSON")
generated_at=$(jq -r '.generated_at' "$OUT_JSON")

{
	cat <<SQL
-- Generado por scripts/gen-demo-catalog.sh; no editar a mano.
-- Snapshot del Debian Security Tracker: $SNAPSHOT_DATE
BEGIN;

CREATE TABLE IF NOT EXISTS demo_meta (
  id           boolean PRIMARY KEY DEFAULT true CHECK (id),
  snapshot     text NOT NULL,
  generated_at timestamptz NOT NULL
);

INSERT INTO demo_meta (id, snapshot, generated_at)
VALUES (true, '$SNAPSHOT_DATE', '$generated_at')
ON CONFLICT (id) DO UPDATE
SET snapshot = EXCLUDED.snapshot,
    generated_at = EXCLUDED.generated_at;

CREATE TABLE IF NOT EXISTS demo_cves (
  cve_id        text NOT NULL,
  product       text NOT NULL,
  severity      text NOT NULL,
  summary       text NOT NULL,
  fixed_version text NOT NULL,
  status        text NOT NULL CHECK (status IN ('afecta', 'no_afecta')),
  source        text NOT NULL,
  PRIMARY KEY (cve_id, product)
);

CREATE INDEX IF NOT EXISTS idx_demo_cves_product ON demo_cves (product);
CREATE INDEX IF NOT EXISTS idx_demo_cves_status ON demo_cves (status);

TRUNCATE demo_cves;

SQL

	if [[ -n $values ]]; then
		cat <<SQL
INSERT INTO demo_cves (cve_id, product, severity, summary, fixed_version, status, source) VALUES
$values;

SQL
	fi

	cat <<'SQL'
COMMIT;
SQL
} >"$OUT_SQL"

echo "catalog.json: $OUT_JSON"
echo "seed.sql:     $OUT_SQL"
jq -r '.products[] | "  \(.name): \(.affecting)/\(.reviewed)"' "$OUT_JSON"
echo "  total: $(jq '[.products[].reviewed] | add // 0' "$OUT_JSON") revisadas, $(jq '[.products[].affecting] | add // 0' "$OUT_JSON") afectan"
