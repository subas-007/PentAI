# The nmap tool image for the sandbox. It is built on the digest-pinned Alpine base and pins
# the nmap package. Build it on the host and load it into the tool engine, as the egress
# gateway is loaded (see docker-compose.yml). The driver names it by content ID.
FROM alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache nmap=7.95-r1
