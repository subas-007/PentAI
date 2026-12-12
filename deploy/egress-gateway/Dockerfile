# Egress gateway for one flow. It holds the flow's network namespace, which the tools share,
# and enforces the flow's egress rules with nftables. Build it on the host and load it into
# the tool engine, as docker-compose.yml describes. Pinned by base digest and package version.
FROM alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache nftables=1.1.1-r0
COPY entrypoint.sh /usr/local/bin/egress-gateway
RUN chmod 0755 /usr/local/bin/egress-gateway
ENTRYPOINT ["/usr/local/bin/egress-gateway"]
# Healthy only once the rules are loaded, because the table exists only then.
HEALTHCHECK --interval=1s --timeout=2s --retries=30 CMD nft list table inet egress >/dev/null 2>&1
