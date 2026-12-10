#!/bin/sh
# Initializes the gateway's SoftHSM token once, in a one-shot container.
# Rerunning is safe: a token that already carries the label is left alone.
#
# The token directory comes from HSM_TOKEN_DIR and lives on its own volume; it
# is never baked into an image or committed. softhsm2-util only accepts PINs as
# arguments, so they are visible in this container's process list for the
# seconds it runs (D1 accepts that exposure). They are never echoed or logged.
set -eu

: "${HSM_TOKEN_DIR:?HSM_TOKEN_DIR must name the token directory}"
label="${HSM_TOKEN_LABEL:-gateway}"
so_pin_file="${HSM_SO_PIN_FILE:-/run/secrets/hsm_so_pin}"
user_pin_file="${HSM_USER_PIN_FILE:-/run/secrets/hsm_user_pin}"

umask 077
mkdir -p "$HSM_TOKEN_DIR"

if [ -z "${SOFTHSM2_CONF:-}" ]; then
    SOFTHSM2_CONF="$(mktemp)"
    printf 'directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\n' \
        "$HSM_TOKEN_DIR" > "$SOFTHSM2_CONF"
    export SOFTHSM2_CONF
fi

if softhsm2-util --show-slots | grep -Eq "^[[:space:]]*Label:[[:space:]]+${label}[[:space:]]*$"; then
    echo "token '${label}' already initialized"
    exit 0
fi

# Strip all whitespace, CR included: the gateway reads the same files with
# str.strip(), and a secret file written on Windows ends in CRLF.
read_pin() { tr -d '[:space:]' < "$1"; }

softhsm2-util --init-token --free --label "$label" \
    --so-pin "$(read_pin "$so_pin_file")" --pin "$(read_pin "$user_pin_file")" > /dev/null
echo "token '${label}' initialized"
