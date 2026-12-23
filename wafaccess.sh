#!/bin/sh
# wafaccess.sh - read-only look at who reached a site through the Sophos WAF
#   sh wafaccess.sh FQDN                              who got in, and what wasn't refused
#   sh wafaccess.sh FQDN "YYYY-MM-DD HH:MM:SS"        same, only after that log time
#   sh wafaccess.sh -i IP                             everything one IP did, on all sites
#   sh wafaccess.sh -i 192.0.2.                       same for a range (end it with a dot)
#   sh wafaccess.sh -i IP "YYYY-MM-DD HH:MM:SS"       same, only after that log time
# Read another log:   LOG=/path/to/file sh wafaccess.sh FQDN
# Read a zipped log:  zcat FILE.gz | LOG=- sh wafaccess.sh FQDN
# Output is SENSITIVE: it shows client IPs. Query strings and cookies are never shown.
LOG="${LOG:-/log/reverseproxy.log}"
usage() { sed -n '3,9p' "$0" | sed 's/^# *//'; exit 1; }
SITE=""; IP=""
case "$1" in
  '') usage;;
  -i) IP="$2"; SINCE="$3"
      case "$IP" in ''|*[!0-9a-fA-F.:]*) usage;; esac;;
  -*) usage;;
  *)  SITE=$(printf '%s' "$1" | tr 'A-Z' 'a-z'); SINCE="$2";;
esac
case "$SINCE" in
  ''|[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]\ [0-9][0-9]:[0-9][0-9]*) ;;
  *) echo "Time must be in quotes, like \"2026-12-16 01:25:00\""; exit 1;;
esac
[ "$LOG" = "-" ] || [ -r "$LOG" ] || { echo "Cannot read $LOG"; exit 1; }

PROG='
function br(n,  k,i,r) {            # value of [name "value"]
  k = "[" n " \""; i = index($0, k); if (!i) return ""
  r = substr($0, i + length(k)); i = index(r, "\"]")
  return i ? substr(r, 1, i - 1) : r
}
function kv(n,  k,i,r) {            # value of name="value"
  k = " " n "=\""; i = index($0, k); if (!i) return ""
  r = substr($0, i + length(k)); i = index(r, "\"")
  return i ? substr(r, 1, i - 1) : r
}
function stamp(  a,p,t) {           # [Wed Dec 16 01:25:30.17 2026]
  if (split(substr($0, 2, 40), a, " ") < 5) return ""
  p = index("JanFebMarAprMayJunJulAugSepOctNovDec", a[2]); if (!p) return ""
  t = substr(a[4], 1, 8)
  return substr(a[5], 1, 4) "-" sprintf("%02d", (p + 2) / 3) "-" sprintf("%02d", a[3]) " " t
}
function client(  i,r) {
  i = index($0, "[client "); if (!i) return ""
  r = substr($0, i + 8); r = substr(r, 1, index(r, "]") - 1)
  sub(/:[0-9]+$/, "", r); return r
}
function wanted(c) {
  c = tolower(c); if (c == want) return 1
  return (want ~ /[.:]$/ && index(c, want) == 1)
}
function clean(u) {                 # hide usernames and emails, shorten
  gsub(/\/users\/[^\/]+/, "/users/<user>", u)
  gsub(/[A-Za-z0-9._+-]+(@|%40)[A-Za-z0-9._-]+/, "<email>", u)
  return length(u) > 100 ? substr(u, 1, 97) "..." : u
}
function probe(u) {                 # paths scanners ask for
  u = tolower(u)
  return (u ~ /\/\.(env|git|svn|hg|aws|ssh|docker|vscode|htpasswd|htaccess|ds_store)/ ||
          u ~ /\/(wp-login|wp-admin|wp-config|xmlrpc\.php|phpmyadmin|phpinfo|cgi-bin|actuator|server-status|vendor\/phpunit|web\.config)/ ||
          u ~ /etc\/passwd/ || u ~ /\.\.\// || u ~ /(%2e%2e|\.\.)(%2f|%5c)/ || u ~ /\/(\(|%28)x(\(|%28)/)
}
function span(c, t) { if (!(c in lo) || t < lo[c]) lo[c] = t; if (t > hi[c]) hi[c] = t }
{ t = stamp() }
t != "" { if (first == "") first = t; last = t }
since != "" && (t == "" || t <= since) { next }
want != "" && index($0, "ModSecurity:") {
  if (!wanted(client())) next
  id = br("id"); if (id == "" || id == "980130" || id == "980140") next
  q = br("unique_id"); if (q == "") q = "line" NR
  if (id == "949110" || id == "959100") { next }
  if (index($0, "Execution error")) next
  if (!((q, id) in had)) { had[q, id] = 1; rule[id " | " substr(br("msg"), 1, 60) " | " tolower(br("hostname"))]++ }
  next
}
index($0, " statuscode=\"") {
  c = kv("srcip"); h = tolower(kv("server")); sub(/:[0-9]+$/, "", h)
  if (c == "") next
  if (want != "") { if (!wanted(c)) next }
  else if (h != site && !(index(site, ".") == 0 && index(h, site ".") == 1)) next
  s = kv("statuscode"); r = kv("reason"); u = kv("url")
  total++; stat[s " | " r (want != "" ? " | " h : "")]++
  all[c]++; span(c, t)
  if (s ~ /^[123]/) ok[c]++
  if (s == "401") bad[c]++
  if (s !~ /^4/ && probe(u)) got[s " | " c " | " clean(u)]++
  if (want != "") {
    page[s " | " h " | " kv("method") " " clean(u)]++
    a = kv("useragent"); if (a == "") a = kv("uagent"); if (a == "") a = "(none logged)"
    agent[substr(a, 1, 120)]++
  }
}
END {
  for (c in all) { n++; if (c in ok) no++ }
  for (p in got) ng += got[p]
  print "A\t" first "\t" last "\t" total + 0 "\t" n + 0 "\t" no + 0 "\t" ng + 0
  for (p in stat) printf "S\t%07d\t%7d  %s\n", stat[p], stat[p], p
  for (c in all) if (want != "" || c in ok)
    printf "I\t%07d\t%7d %7d  %s  %s  %s\n", ok[c], ok[c], all[c], lo[c], hi[c], c
  for (c in bad) printf "L\t%07d\t%7d  %s\n", bad[c], bad[c], c
  for (p in got) printf "G\t%07d\t%7d  %s\n", got[p], got[p], p
  for (p in page) printf "P\t%07d\t%7d  %s\n", page[p], page[p], p
  for (p in rule) printf "R\t%07d\t%7d  %s\n", rule[p], rule[p], p
  for (p in agent) printf "U\t%07d\t%7d  %s\n", agent[p], agent[p], p
}'
OUT=$(LC_ALL=C awk -v site="$SITE" -v want="$(printf '%s' "$IP" | tr 'A-F' 'a-f')" -v since="$SINCE" "$PROG" "$LOG")
sect() {
  R=$(printf '%s\n' "$OUT" | grep "^$1	" | sort -r | cut -f3-)
  [ -z "$R" ] && { echo "  (none)"; return; }
  N=$(printf '%s\n' "$R" | wc -l); printf '%s\n' "$R" | head -n "$2"
  [ "$N" -gt "$2" ] && echo "    ... $((N - $2)) more not shown"
  return 0
}
A=$(printf '%s\n' "$OUT" | grep '^A	')
fld() { printf '%s\n' "$A" | cut -f"$1"; }

echo "=== WAF access check === SENSITIVE: shows client IPs"
echo "Log covers:        $(fld 2) to $(fld 3) (log time)"
[ -n "$SINCE" ] && echo "Only counting:     after $SINCE"
echo "Requests:          $(fld 4) from $(fld 5) IPs"
echo "IPs let in:        $(fld 6) (at least one 1xx, 2xx or 3xx response)"
echo "Probes not refused: $(fld 7)"
echo
if [ -n "$IP" ]; then echo "--- Responses (status | reason | site)"; else echo "--- Responses (status | reason)"; fi
sect S 20
echo
echo "--- Scanner-style requests NOT refused (status | IP | URL) - look at any 200"
sect G 20
echo
if [ -n "$IP" ]; then echo "--- IPs matching $IP"; else echo "--- IPs that were let in"; fi
echo "     OK     ALL  FIRST SEEN           LAST SEEN            IP"
sect I 25
echo
echo "--- Failed logins: 401 responses by IP"
sect L 10
if [ -n "$IP" ]; then
  echo
  echo "--- Requests (status | site | method and URL)"
  sect P 30
  echo
  echo "--- WAF rules matched (ID | message | site)"
  sect R 20
  echo
  echo "--- User agents (can be faked)"
  sect U 10
fi
echo
echo "To recheck later, add this time:  \"$(fld 3)\""
