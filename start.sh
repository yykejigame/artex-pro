#!/bin/sh
# ARTEX supervisor start script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                       run in the foreground (Ctrl-C to stop)
#   nohup ./start.sh >artex.log 2>&1 &   run persistently in the background
#   ./start.sh -addr :9000           extra arguments are passed through to artex as-is
#
# It does exactly one thing: run artex and, once the process exits, decide by exit code whether to relaunch it.
#
#   0      user stopped normally  -> exit the loop
#   other  crash               -> rerun after backoff (1→2→4... up to 60 seconds)
set -u

cd "$(dirname "$0")" || exit 1

# Optional workstation override (not committed): ARTEX_LOCAL_NO_AUTH=1 for loopback-only use.
if [ -f ./local-no-auth.env ]; then
	# shellcheck disable=SC1091
	set -a
	. ./local-no-auth.env
	set +a
fi

BIN=./artex
[ -x "$BIN" ] || { echo "[artex] executable $BIN not found" >&2; exit 1; }

# Listen port taken from -addr ("host:port" or ":port"), empty on artex's default.
PORT=
prev=
for a in "$@"; do
	case "$a" in
	-addr=*) PORT="${a#-addr=}" ;;
	esac
	[ "$prev" = "-addr" ] && PORT="$a"
	prev="$a"
done
PORT="${PORT##*:}"

MAX_DELAY=60

child=0
stopping=0

# Forward stop signals to artex itself.
#
# Under Docker this is required: docker stop sends SIGTERM only to PID 1 (this script),
# never to the child. Without forwarding, artex never sees the signal and cannot shut down gracefully; after 10 seconds it gets
# hard-killed by SIGKILL and any running task is cut off mid-flight.
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

# Wait for the listen port instead of fighting for it. A second supervisor used to
# load every task from PG, exit with "address already in use" and retry on backoff
# (six restarts in six minutes on 2026-12-23), and every hand-over of the port cut
# all live console connections. Returns 2 when a stop arrives while waiting, 1 when
# the port is still held after ten minutes.
wait_for_port() {
	[ -n "$PORT" ] && command -v lsof >/dev/null 2>&1 || return 0
	tries=0
	while lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; do
		if [ "$tries" -eq 0 ]; then
			echo "[artex] port $PORT is held by pid $(lsof -t -nP -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null | head -n 1); waiting for it to exit" >&2
		fi
		if [ "$tries" -ge 120 ]; then
			echo "[artex] port $PORT still in use after 10 min, giving up" >&2
			return 1
		fi
		sleep 5 &
		child=$!
		wait "$child"
		child=0
		[ "$stopping" -eq 1 ] && return 2
		tries=$((tries + 1))
	done
	return 0
}

delay=1
while :; do
	# A stop that arrived after the last check (e.g. during the backoff below) must not start artex again.
	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	wait_for_port
	case $? in
	1) exit 1 ;;
	2)
		echo "[artex] stopped"
		exit 0
		;;
	esac

	"$BIN" "$@" &
	child=$!

	# A signal interrupts wait and makes it return >128. At that point the child is still shutting down gracefully;
	# wait must be called once more to get its real exit code.
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[artex] exited normally"
			exit 0
			;;
		*)
			echo "[artex] abnormal exit (code=$code), restarting in ${delay}s" >&2
			# Sleep in the background and wait on it: a trap runs only after a foreground command
			# returns, but it interrupts wait at once, and forward() kills the sleep. A stop during
			# the backoff (up to 60 seconds, past docker stop's 10-second grace period) then exits now.
			sleep "$delay" &
			child=$!
			wait "$child"
			child=0
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
