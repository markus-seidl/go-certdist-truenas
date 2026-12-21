#!/usr/bin/env bash

set -e

echo "Using configuration file: $PERSIST_DIR/config.yml"
/certdist client "$PERSIST_DIR/config.yml"
# certdist only runs renew_commands when it downloads a new certificate. Always check that TrueNAS
# serves the downloaded certificate, so a failed update is repaired on the next run.
/certdist-truenas -cert "$PERSIST_DIR/fullchain.pem" -key "$PERSIST_DIR/privkey.pem"
