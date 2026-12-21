#!/bin/sh
set -eu
ssh -N -T -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -L 127.0.0.1:8471:/home/angelfreak/traffic/run/dashboard.sock hetzdock
