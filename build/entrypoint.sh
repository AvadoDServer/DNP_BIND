#!/bin/sh

# Clean up old files
rm -f /etc/bind/*.hosts
rm -f /etc/bind/*.jnl
 
# Persistent RFC 5011 trust-anchor state (see managed-keys-directory in named.conf)
# named does not start without this folder
[ -d /etc/bind/managed-keys ] || rm -f /etc/bind/managed-keys
mkdir -p /etc/bind/managed-keys

# supervisord refuses to start without this variable (an empty env file after a
# power cut is enough), so always set it
export EXTRA_OPTS="${EXTRA_OPTS:-}"

echo "copying hosts/config"
cp /config/*.hosts /etc/bind/
cp /config/named.conf /etc/bind/named.conf

# exec: supervisord replaces this shell as PID 1 and handles SIGTERM (stops
# named, then exits). A shell PID 1 ignored SIGTERM, so every bind update
# waited the full docker stop timeout (180 s) before the container was killed.
exec supervisord -c /supervisord.conf