#!/usr/bin/env bash

set -e

if [[ -n "$CERTDIST_CONFIG_YAML64" ]]; then
    # The config contains the age private key: keep the decoded file private and remove it afterwards.
    /certdist client
else
    CONFIG_FILE="$PERSIST_DIR/config.yml"
    echo "Using configuration file: $CONFIG_FILE"
    /certdist client "$CONFIG_FILE"
fi

# certdist only runs renew_commands when it downloads a new certificate. Always check that TrueNAS
# serves the downloaded certificate, so a failed update is repaired on the next run.
/certdist-truenas -cert "$PERSIST_DIR/fullchain.pem" -key "$PERSIST_DIR/privkey.pem"
