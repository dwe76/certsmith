#!/bin/bash
cert="$1"
[ -z "$cert" ] && { echo "Usage: $0 <certificate.pem>"; exit 1; }

openssl x509 -in "$cert" -noout -text -certopt no_aux,no_extensions && \
openssl x509 -in "$cert" -noout -text -certopt no_aux | grep -i "X509v3 extensions" -A 100 | tail -n +2
