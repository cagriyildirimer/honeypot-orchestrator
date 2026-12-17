# Disposable high-interaction box (roadmap G). It must look like the same
# Ubuntu 22.04.3 server the emulated shell shows: same users and uids, same
# hostname (set per session by the broker), same kernel strings, same bait
# files (copied in per session). Containers from this image run with no
# network, no capabilities and tight limits, and are deleted after use.
FROM golang:1.25-alpine AS init
WORKDIR /src
COPY init.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /init init.go

FROM ubuntu:22.04

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash-completion ca-certificates curl wget less vim-tiny nano file unzip \
      procps psmisc lsof iproute2 net-tools iputils-ping netcat-openbsd \
      openssh-client python3-minimal cron libcap2-bin \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

# Accounts as in the emulated /etc/passwd (uids matter: files copied in by
# the broker are owned by these ids).
RUN groupadd -g 998 svc_backup && useradd -u 998 -g 998 -d /var/backups -s /bin/bash svc_backup \
 && useradd -m -u 1000 -U -c Ubuntu -s /bin/bash ubuntu \
 && useradd -m -u 1001 -U -c ',,,' -s /bin/bash deploy \
 && useradd -m -u 1002 -U -c ',,,' -s /bin/bash dbadmin \
 && chmod 750 /home/ubuntu /home/deploy /home/dbadmin \
 && mkdir -p /home/ubuntu/.ssh /var/www/html /var/backups /srv/backups \
 && touch /home/ubuntu/.ssh/authorized_keys && chmod 700 /home/ubuntu/.ssh && chmod 600 /home/ubuntu/.ssh/authorized_keys \
 && chown -R ubuntu:ubuntu /home/ubuntu/.ssh \
 && chown svc_backup:svc_backup /var/backups /srv/backups \
 && chown -R www-data:www-data /var/www \
 && printf '<!DOCTYPE html>\n<html><head><title>Intranet</title></head><body><h1>Intranet</h1><p>Internal use only.</p></body></html>\n' > /var/www/html/index.html

# Same release and kernel strings as the persona. The container shares the
# host kernel, so uname is wrapped; /proc/version still shows the real one
# (use gVisor via HONEYPOT_SANDBOX_RUNTIME=runsc to hide the host kernel).
RUN sed -i -e 's/^VERSION=.*/VERSION="22.04.3 LTS (Jammy Jellyfish)"/' \
           -e 's/^PRETTY_NAME=.*/PRETTY_NAME="Ubuntu 22.04.3 LTS"/' /usr/lib/os-release \
 && sed -i 's/^DISTRIB_DESCRIPTION=.*/DISTRIB_DESCRIPTION="Ubuntu 22.04.3 LTS"/' /etc/lsb-release \
 && mv /usr/bin/uname /usr/lib/uname.real
COPY uname /usr/bin/uname
RUN chmod 755 /usr/bin/uname

# Nothing in this image needs setuid; with no-new-privileges they are
# useless anyway, but remove the bits so nothing tries. File capabilities
# would make exec fail outright ("Operation not permitted"), so ping falls
# back to its unprivileged ICMP socket and fails like on a box without a
# route ("Network is unreachable").
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true \
 && setcap -r /usr/bin/ping

COPY --from=init /init /usr/sbin/init
CMD ["/sbin/init"]
