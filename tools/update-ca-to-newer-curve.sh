#!/bin/bash
set -e
#
# https://github.com/smallstep/certificates/issues/2869#issuecomment-7497448840
#

CURVE=P-384
CURVE=P-521

ROOT_CA_TEXT="Example Root CA ${CURVE}"
INTERMEDIATE_CA_TEXT="Example Intermediate CA ${CURVE}"

VALIDITY=87660h

# KEY_ROOT_CA="root_ca_key_${CURVE}"
# CERT_ROOT_CA="root_ca_${CURVE}.crt"
# CERT_INTERMEDIATE_CA="intermediate_ca_${CURVE}.crt"
# KEY_INTERMEDIATE_CA="intermediate_ca_key_${CURVE}"

KEY_ROOT_CA="root_ca_key"
CERT_ROOT_CA="root_ca.crt"
CERT_INTERMEDIATE_CA="intermediate_ca.crt"
KEY_INTERMEDIATE_CA="intermediate_ca_key"

step certificate create "${ROOT_CA_TEXT}" \
    $(step path)/certs/${CERT_ROOT_CA} $(step path)/secrets/${KEY_ROOT_CA} \
    --kty EC --curve ${CURVE} --not-after ${VALIDITY} --profile=root-ca

step certificate create "${INTERMEDIATE_CA_TEXT}" \
    $(step path)/certs/${CERT_INTERMEDIATE_CA} $(step path)/secrets/${KEY_INTERMEDIATE_CA} \
    --ca $(step path)/certs/${CERT_ROOT_CA} --ca-key $(step path)/secrets/${KEY_ROOT_CA} \
    --kty EC --curve ${CURVE} --not-after ${VALIDITY} --profile=intermediate-ca
