# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Techroka Authors
#
# qsafe-runtime: the ONLY permissions the QSafe ingest AppRole gets.
# New data keys, unwrap, rewrap (KEK rotation job) and blind-index HMACs.
# No encrypt, no datakey/wrapped, no key read/write/rotate/config, no export,
# no backup. The role is created with token_no_default_policy=true, so the
# token self-lookup/renew paths are listed here explicitly.
# openbao-dev-setup.sh replaces "transit/" with QSAFE_OPENBAO_TRANSIT_MOUNT.

path "transit/datakey/plaintext/qsafe-kek" {
  capabilities = ["update"]
}

path "transit/decrypt/qsafe-kek" {
  capabilities = ["update"]
}

path "transit/rewrap/qsafe-kek" {
  capabilities = ["update"]
}

path "transit/hmac/qsafe-hmac" {
  capabilities = ["update"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}
