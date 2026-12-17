#!/bin/sh
if [ ! -s "${NGINX_ENVSUBST_OUTPUT_DIR:-/tmp/conf.d}/default.conf" ]; then
  echo "panel site config was not rendered; refusing to start" >&2
  exit 1
fi
