#!/bin/bash

set -euxo pipefail

cd /src

. ./ci/install-test-deps.sh

if [ "$SKIP_TSS_MINIMAL" = 0 ]; then
    libpath=/usr/local/lib
    if [ "$USE_SWTPM_PKG" = 1 ]; then
        libpath=
    fi

    TPM_STATE="$(mktemp -d)"
    SWTPM_PIDS=()
    trap 'for pid in "${SWTPM_PIDS[@]}"; do kill "$pid" || true; done; rm -rf "$TPM_STATE"' EXIT

    start_swtpm() {
        local state_dir="$TPM_STATE/$1" port="$2" control_port=$(( $2 + 1 ))
        mkdir "$state_dir"
        LD_LIBRARY_PATH=$libpath swtpm socket \
            --tpm2 \
            --tpmstate dir="$state_dir" \
            --port "$port" \
            --ctrl "type=tcp,port=$control_port" \
            --flags not-need-init,startup-clear &
        SWTPM_PIDS+=("$!")
    }

    start_swtpm tss-minimal 2321
    # The tss-minimal suite uses the same persistent index as tpmd's endorsement key.
    start_swtpm tpmd 2323
    export AZIOT_TPMD_TEST_TCTI=swtpm:port=2323
fi

make SKIP_TSS_MINIMAL="$SKIP_TSS_MINIMAL" VENDOR_LIBTSS="${VENDOR_LIBTSS:-0}" V=1 test-release
