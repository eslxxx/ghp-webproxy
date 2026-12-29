#!/bin/sh
exec gunicorn -w 1 -k gthread --threads 16 \
  -b "0.0.0.0:${PORT:-8090}" \
  --no-control-socket app:app
