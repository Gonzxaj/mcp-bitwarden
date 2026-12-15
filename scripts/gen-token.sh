#!/bin/sh
set -eu
umask 077
out=${1:?Indicá la ruta de un archivo nuevo}
token=$(openssl rand -base64 32)
# ln publica el archivo completo y falla si el destino ya existe.
tmp=$(mktemp "$out.XXXXXX")
trap 'rm -f "$tmp"' EXIT
printf '%s' "${token%=}" | tr '+/' '-_' > "$tmp"
chmod 600 "$tmp"
ln -T "$tmp" "$out"
