# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Techroka Authors
#
# qsafe-operator: KEK lifecycle steps run by a person, never by ingest.
# Used by 'qsafe crypto rotate-kek' and 'qsafe crypto set-min-version' with a
# short-lived token (QSAFE_OPENBAO_OPERATOR_TOKEN_FILE). Still no decrypt,
# export, backup or delete: this policy cannot read any QSafe data.

path "transit/keys/qsafe-kek" {
  capabilities = ["read"]
}

path "transit/keys/qsafe-kek/rotate" {
  capabilities = ["update"]
}

# Only min_decryption_version may be changed: the same endpoint could
# otherwise make the key exportable or deletable.
path "transit/keys/qsafe-kek/config" {
  capabilities       = ["update"]
  allowed_parameters = {
    "min_decryption_version" = []
  }
}

path "transit/keys/qsafe-hmac" {
  capabilities = ["read"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}
