#!/bin/bash
# Apply signed Alpine maintenance packages on the current upstream base.
set -euo pipefail
for base in caddy:2.11-alpine fjord-authelia:4.39.28-musl;do
 target="local/$base-updated"
 user=$(docker image inspect "$base" --format '{{.Config.User}}')
 {
   echo "FROM $base"
   echo 'USER 0:0'
   echo 'RUN apk upgrade --no-cache'
   if [[ -n $user ]];then echo "USER $user";fi
 } | docker build --no-cache -t "$target" -
done
