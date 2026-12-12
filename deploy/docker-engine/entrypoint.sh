#!/bin/sh
# Entrypoint for the tool engine. It wraps the pinned image's own entrypoint, which
# generates the engine's TLS material into /certs and then sets the client key to 0644
# so that arbitrary client contexts can read it. This project has one client, the
# backend, which reads the key through the engine's group. So the key is set to 0640
# instead. The wrapper refuses to start unless the upstream line it changes is exactly
# as expected, so an image change cannot quietly leave the key world-readable.
set -eu

upstream=/usr/local/bin/dockerd-entrypoint.sh
patched=/tmp/dockerd-entrypoint.sh

if ! grep -qF 'chmod 0644 "$dir/client/key.pem"' "$upstream"; then
	echo "pentagi: the upstream client key chmod line changed; refusing to start" >&2
	exit 1
fi
sed 's|chmod 0644 "\$dir/client/key.pem"|chmod 0640 "\$dir/client/key.pem"|' "$upstream" > "$patched"
if ! grep -qF 'chmod 0640 "$dir/client/key.pem"' "$patched"; then
	echo "pentagi: could not apply the client key permission change; refusing to start" >&2
	exit 1
fi

umask 027
exec sh "$patched"
