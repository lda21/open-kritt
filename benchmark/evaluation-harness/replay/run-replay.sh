#!/bin/bash
# Runs replay.py in a throwaway container: engine image, engine source read-only, dvna-bench read-only,
# read-only database session, no model calls. Output in /var/log/okbench/replay.
set -u
R=/var/log/okbench/replay; mkdir -p $R; chmod 700 $R
ENVF=/root/.okreplay-env; umask 077
docker exec open-kritt-engine sh -c 'printf "DATABASE_URL=%s\n" "$DATABASE_URL"' > $ENVF
docker run --rm -i --name okreplay --network container:open-kritt-db --cap-drop ALL --security-opt no-new-privileges:true \
  --read-only --tmpfs /tmp --memory 1g --pids-limit 256 -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/app --env-file $ENVF \
  -v /opt/open-kritt/engine:/app:ro -v /opt/open-kritt/local_repos/dvna-bench:/src:ro -v $R:/out \
  -w /app --entrypoint python3 open-kritt-engine:daybreak-3257199 /out/replay.py 1 > $R/replay.log 2>&1
RC=$?; rm -f $ENVF
echo "replay rc=$RC"; ls -la $R
