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
USER root
RUN sed -i 's/^worker_processes.*/worker_processes 2;/' /etc/nginx/nginx.conf
USER 101

COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
# Port 80 inside the container; compose sets net.ipv4.ip_unprivileged_port_start=0.
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
