#!/usr/bin/env bash
# Starts a backbone broker as production runs one: a TLS listener on which every
# client authenticates by SCRAM and is held to its ACLs. The broker mints its own
# authority on its first start and discards its key, so no key exists outside the
# container, and keeps what it minted when it is started again, so a client that
# trusts its authority.pem goes on trusting it. A client beside the broker reaches
# it by its name on 9092, and one on the host by SEAGULL_SECURED_ADVERTISED_PORT of
# the loopback, when it is given, which leads to 9093. Brokers of one cluster name
# each other in SEAGULL_SECURED_SEEDS; flags given to the script go to the broker.
set -euo pipefail
name=${SEAGULL_SECURED_NAME:-redpanda-secured}
tls=/tmp/tls
if [ ! -s "$tls/broker.pem" ]; then
  mkdir -p "$tls"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
    -subj "/CN=Seagull secured test backbone $name" -keyout "$tls/authority.key" -out "$tls/authority.pem" 2> /dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$name" \
    -keyout "$tls/broker.key" -out "$tls/broker.csr" 2> /dev/null
  printf 'subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' "$name" > "$tls/extensions"
  openssl x509 -req -in "$tls/broker.csr" -CA "$tls/authority.pem" -CAkey "$tls/authority.key" -CAcreateserial \
    -days 2 -extfile "$tls/extensions" -out "$tls/broker.pem" 2> /dev/null
  rm -f "$tls/authority.key" "$tls/broker.csr" "$tls/extensions"
fi

seeds=""
for seed in ${SEAGULL_SECURED_SEEDS:-}; do
  seeds="$seeds${seeds:+, }{host: {address: $seed, port: 33145}}"
done
listeners="" advertised="" encrypted=""
listen() {
  listeners+="${listeners:+, }{name: $1, address: 0.0.0.0, port: $2, authentication_method: sasl}"
  advertised+="${advertised:+, }{name: $1, address: $3, port: $4}"
  encrypted+="${encrypted:+, }{name: $1, enabled: true, cert_file: $tls/broker.pem, key_file: $tls/broker.key, require_client_auth: false}"
}
listen named 9092 "$name" 9092
[ -z "${SEAGULL_SECURED_ADVERTISED_PORT:-}" ] || listen published 9093 127.0.0.1 "$SEAGULL_SECURED_ADVERTISED_PORT"
cat > /etc/redpanda/.bootstrap.yaml << YAML
superusers: [backbone-migrator]
kafka_enable_authorization: true
write_caching_default: "false"
YAML
cat > /etc/redpanda/redpanda.yaml << YAML
redpanda:
  data_directory: /var/lib/redpanda/data
  seed_servers: [$seeds]
  rpc_server: {address: 0.0.0.0, port: 33145}
  advertised_rpc_api: {address: $name, port: 33145}
  kafka_api: [$listeners]
  advertised_kafka_api: [$advertised]
  kafka_api_tls: [$encrypted]
  admin:
    - {address: 0.0.0.0, port: 9644}
  developer_mode: true
YAML
exec rpk redpanda start --node-id="${SEAGULL_SECURED_NODE_ID:-0}" --smp=1 --memory="${SEAGULL_SECURED_MEMORY:-1G}" \
  --reserve-memory=0M --overprovisioned --check=false "$@"
