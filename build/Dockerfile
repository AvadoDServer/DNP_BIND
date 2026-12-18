# Pin the base image to a specific Alpine version + digest instead of the
# floating "alpine:latest" tag. This makes builds reproducible and prevents
# silently picking up a changed/compromised upstream image.
# alpine:3.25 (multi-arch index digest, resolved 2026-12-18, supported until
# 2028-11). Its bind is the 9.20 series; 9.18 gets no security fixes any more.
FROM --platform=linux/amd64 alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

# --no-cache always pulls the current package index, so security updates for
# bind/supervisor are still picked up at build time despite the pinned base.
#RUN apk --no-cache add bind dnscrypt-proxy supervisor && \
RUN apk --no-cache upgrade && \
    apk --no-cache add bind supervisor && \
    mkdir -p /var/bind/log

# COPY bind /etc/bind/
COPY bind /config/
COPY entrypoint.sh /usr/bin/

COPY supervisord.conf clock-watch.sh ./
# COPY dnscrypt-proxy.toml .

EXPOSE 53/udp

ENTRYPOINT [ "entrypoint.sh" ]