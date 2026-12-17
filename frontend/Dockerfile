# Build stage
# node:18 is EOL; 22 is the current LTS (CI also builds with 20 and 22).
FROM node:22-alpine AS build
WORKDIR /app
COPY package*.json ./
# No lockfile yet (planned for wave 2, then switch to `npm ci`).
RUN npm install --no-audit --no-fund
COPY . .
RUN npm run build

# Production stage: unprivileged nginx (runs as uid 101, pid/temp files in /tmp),
# so the container works with read_only: true + a /tmp tmpfs.
FROM nginxinc/nginx-unprivileged:stable-alpine

# Cap worker processes: "auto" would spawn one per host CPU, which can exceed
# the compose pids_limit on large hosts.
# The site config is a template rendered at start into /tmp (the root
# filesystem is read-only), so the redirect knows the published TLS port.
USER root
RUN sed -i -e 's/^worker_processes.*/worker_processes 2;/' \
      -e 's|include /etc/nginx/conf.d/\*.conf;|include /tmp/conf.d/*.conf;|' /etc/nginx/nginx.conf \
 && grep -q 'include /tmp/conf.d/\*.conf;' /etc/nginx/nginx.conf \
 && rm -f /etc/nginx/conf.d/default.conf
USER 101

ENV NGINX_ENVSUBST_OUTPUT_DIR=/tmp/conf.d \
    NGINX_ENVSUBST_FILTER=^PANEL_ \
    PANEL_HTTPS_PORT=8443

COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/templates/default.conf.template
# /tmp is an empty tmpfs: create the render target before the envsubst step
# (20-*) and refuse to start if no site config came out of it, instead of
# running an nginx that serves nothing.
COPY --chmod=0755 docker/05-render-dir.sh docker/25-require-site.sh /docker-entrypoint.d/
# 8443 serves the panel over TLS, 8080 only redirects to it. Both are
# unprivileged ports, so no sysctl or capability is needed.
EXPOSE 8080 8443
CMD ["nginx", "-g", "daemon off;"]
