#!/bin/bash
# Lifts the Sol run's Codex usage cap at the operator's request (2026-12-06), without interrupting work.
# Sets the STOP file so the supervisor exits at its next loop check, after the running arm completes,
# then restarts it with CAP=100. With CAP=100 the guard stops a run only when a Codex usage window is
# fully used, which is where the provider itself stops serving; the run never draws on paid overage
# and is resumable from done.txt. Every other guard stop (refusal, cyber block, egress or auth failure,
# unexpected model or access program) is unchanged.
set -u
D=/var/log/okbench/sol; LOG=$D/supervisor.log; NEWCAP=${NEWCAP:-100}
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $LOG; }
OLD=$(pgrep -o -f 'run-sol\.sh')
[ -n "$OLD" ] || { log "lift-cap: supervisor not running; nothing to do"; exit 1; }
[ -e $D/STOP ] && { log "lift-cap: STOP already present; not touching it"; exit 1; }
touch $D/STOP
log "lift-cap: STOP set; supervisor $OLD exits after the current arm, then restarts with CAP=$NEWCAP"
while kill -0 "$OLD" 2>/dev/null; do sleep 20; done
rm -f $D/STOP
if tail -3 $LOG | grep -q "STOP file present; exiting"; then
  cd $D && CAP=$NEWCAP setsid nohup bash $D/run-sol.sh >> $D/run-sol.out 2>&1 < /dev/null &
  sleep 5
  log "lift-cap: supervisor restarted with CAP=$NEWCAP (pid $(pgrep -o -f 'run-sol\.sh'))"
else
  log "lift-cap: supervisor exited for another reason; not restarting"
fi
