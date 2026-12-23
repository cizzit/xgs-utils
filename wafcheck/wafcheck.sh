#!/bin/sh
# wafcheck.sh - read-only summary of Sophos WAF filter rule hits for one site
#   sh wafcheck.sh                              list sites with hits
#   sh wafcheck.sh FQDN                         summary, whole log
#   sh wafcheck.sh FQDN "YYYY-MM-DD HH:MM:SS"   summary, only after that log time
#   sh wafcheck.sh FQDN -d RULEID               last 20 matches in full (SENSITIVE)
# Read another log:  LOG=/path/to/file sh wafcheck.sh FQDN
LOG="${LOG:-/log/reverseproxy.log}"
SITE="$1"; SINCE=""; DETAIL=""
if [ "$2" = "-d" ]; then
  DETAIL="$3"
  case "$DETAIL" in ''|*[!0-9]*) echo "Usage: sh wafcheck.sh FQDN -d RULEID"; exit 1;; esac
elif [ -n "$2" ]; then
  SINCE="$2"
  case "$SINCE" in
    [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]\ [0-9][0-9]:[0-9][0-9]*) ;;
    *) echo "Time must be in quotes, like \"2026-12-16 01:25:00\""; exit 1;;
  esac
fi
[ -r "$LOG" ] || { echo "Cannot read $LOG"; exit 1; }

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
function ours(h) {
  h = tolower(h); sub(/:[0-9]+$/, "", h)
  if (h == site) return 1
  return (index(site, ".") == 0 && index(h, site ".") == 1)
}
function ip(  i,r) {
  i = index($0, "[client "); if (!i) return "?"
  r = substr($0, i + 8); r = substr(r, 1, index(r, "]") - 1)
  sub(/:[0-9]+$/, "", r); return r
}
function clean(u) {                 # hide usernames and emails in paths
  gsub(/\/users\/[^\/]+/, "/users/<user>", u)
  gsub(/[A-Za-z0-9._+-]+(@|%40)[A-Za-z0-9._-]+/, "<email>", u)
  return length(u) > 110 ? substr(u, 1, 107) "..." : u
}
function where(  s) {               # parameter NAME only, never its value
  s = $0
  if (match(s, /found within [A-Z_]+(:[A-Za-z0-9_.$-]+)?/)) s = substr(s, RSTART + 13, RLENGTH - 13)
  else if (match(s, / at (ARGS|ARGS_NAMES|ARGS_GET|ARGS_POST|REQUEST_[A-Z_]+|RESPONSE_[A-Z_]+|FILES|FILES_NAMES|XML|TX)(:[A-Za-z0-9_.$-]+)?/)) s = substr(s, RSTART + 4, RLENGTH - 4)
  else return "-"
  sub(/\.$/, "", s); return substr(s, 1, 50)
}
function key(c, u) {                # client + URL, ignoring how the URL was encoded
  u = tolower(u)
  gsub(/%[0-9a-f][0-9a-f]/, "", u); gsub(/\\x[0-9a-f][0-9a-f]/, "", u); gsub(/[^a-z0-9]/, "", u)
  return c " " u
}
function kind(i) {
  if (i ~ /^(920|911)...$/) return "PROTOCOL"
  if (i ~ /^913...$/) return "SCANNER"
  if (i ~ /^95....$/) return "RESPONSE"
  if (i ~ /^(921|93.|94.)...$/) return "ATTACK"
  return "OTHER"
}
{ t = stamp() }
t != "" { if (first == "") first = t; last = t }
since != "" && (t == "" || t <= since) { next }
index($0, "ModSecurity:") {
  h = br("hostname"); id = br("id"); if (h == "" || id == "") next
  if (site == "") {
    if (index($0, "Access denied")) deny[h]++
    seen[h]++; next
  }
  if (!ours(h)) next
  if (detail != "") {
    if (id == detail) print t " | " ip() " | " br("uri") " | " substr(br("data"), 1, 250)
    next
  }
  q = br("unique_id"); if (q == "") q = "line" NR
  if (index($0, "Access denied")) { blocked[q] = 1; bkey[q] = key(ip(), br("uri")); buri[q] = clean(br("uri")) }
  if (id == "949110" || id == "959100") {
    over[q] = 1; x = br("msg")
    if (match(x, /Total Score: [0-9]+/)) score[q] = substr(x, RSTART + 13, RLENGTH - 13)
    next
  }
  if (id == "980130" || id == "980140") next
  u = clean(br("uri")); w = where(); c = ip()
  if (index($0, "Execution error")) { gaveup[id " | " u]++; next }   # rule did not match, it ran out of effort
  if (!((q, id) in had)) {
    had[q, id] = 1; list[q] = list[q] " " id; uri[q] = u
    hits[id]++; msg[id] = substr(br("msg"), 1, 60)
    if (!((id, c) in ips)) { ips[id, c] = 1; nip[id]++ }
  }
  if (!((q, id, w) in hw)) { hw[q, id, w] = 1; place[id " | " u " | " w]++ }
  next
}
site != "" && detail == "" && index($0, " statuscode=\"403\"") {
  if (!ours(kv("server"))) next
  if (tolower(kv("url")) ~ /proxy\.(ashx|jsp|php)$/) {
    x = kv("querystring"); sub(/^\?/, "", x); sub(/[?&].*/, "", x)
    if (x ~ /^https?:\/\//) { sub(/^https?:\/\/[^\/]*/, "", x); proxy[(kv("reason") == "WAF Anomaly" ? "WAF" : "server") " | " clean(x)]++ }
    else proxy[(kv("reason") == "WAF Anomaly" ? "WAF" : "server") " | (no destination in URL)"]++
  }
  r = kv("reason")
  if (r == "WAF Anomaly") { x = key(kv("srcip"), kv("url")); anom[x]++; aurl[x] = clean(kv("url")) }
  else other[r " | " clean(kv("url"))]++
}
END {
  if (site == "") { for (h in seen) printf "S%07d\t%d\t%d\t%s\n", deny[h], deny[h], seen[h], h; exit }
  if (detail != "") exit
  for (q in blocked) nb++
  for (q in over) if (!(q in blocked)) nm++
  # every WAF Anomaly 403 should pair with one blocked request; report any left over
  for (q in blocked) {
    paired[bkey[q]]++
    if (!(q in list)) { nx++; noid["blocked, but no rule ID logged | " buri[q]]++ }
  }
  for (x in anom) {
    n = anom[x] - paired[x]
    if (n > 0) { nx += n; noid["no matching rule line | " aurl[x]] += n }
  }
  print "A\t" nb + 0 "\t" nm + 0 "\t" first "\t" last "\t" nx + 0
  for (q in list) if (q in blocked) {
    n = split(list[q], a, " ")
    for (i = 2; i <= n; i++) for (j = i; j > 1 && a[j] + 0 < a[j-1] + 0; j--) { x = a[j]; a[j] = a[j-1]; a[j-1] = x }
    s = a[1]; for (i = 2; i <= n; i++) s = s " + " a[i]
    for (i = 1; i <= n; i++) bl[a[i]]++
    combo[s " | score " (q in score ? score[q] : "?") " | " uri[q]]++
  }
  for (i in hits) printf "R\t%07d\t%-8s %7d %7d %5d  %-9s %s\n", bl[i], i, bl[i], hits[i], nip[i], kind(i), msg[i]
  for (p in place) printf "P\t%07d\t%7d  %s\n", place[p], place[p], p
  for (p in combo) printf "C\t%07d\t%7d  %s\n", combo[p], combo[p], p
  for (p in gaveup) printf "E\t%07d\t%7d  %s\n", gaveup[p], gaveup[p], p
  for (p in noid) printf "U\t%07d\t%7d  %s\n", noid[p], noid[p], p
  for (p in proxy) printf "X\t%07d\t%7d  %s\n", proxy[p], proxy[p], p
  for (p in other) printf "O\t%07d\t%7d  %s\n", other[p], other[p], p
}'
SITE=$(printf '%s' "$SITE" | tr 'A-Z' 'a-z')
run() { LC_ALL=C awk -v site="$SITE" -v since="$SINCE" -v detail="$DETAIL" "$PROG" "$LOG"; }

if [ -z "$SITE" ]; then
  echo "Sites with filter rule hits (blocked, log lines, site):"
  run | sort -r | cut -f2-; exit
fi
if [ -n "$DETAIL" ]; then
  echo "SENSITIVE: matched request data. Do not paste without checking it."
  run | tail -n 20; exit
fi

OUT=$(run)
sect() { printf '%s\n' "$OUT" | grep "^$1" | sort -r | cut -f3- | head -n "$2"; }
set -- "$(printf '%s\n' "$OUT" | grep '^A')"
fld() { printf '%s\n' "$1" | cut -f"$2"; }
echo "=== WAF filter check ==="
echo "Log covers:       $(fld "$1" 4) to $(fld "$1" 5) (log time)"
[ -n "$SINCE" ] && echo "Only counting:    after $SINCE"
echo "Blocked requests: $(fld "$1" 2)"
[ "$(fld "$1" 3)" != "0" ] && echo "Over the limit but not blocked (Monitor mode?): $(fld "$1" 3)"
[ "$(fld "$1" 6)" != "0" ] && echo "WAF blocks with no rule to show: $(fld "$1" 6)"
echo
echo "--- Rules that fired"
echo "ID       BLOCKED    HITS   IPS  TYPE      MESSAGE"
sect R 40
echo
echo "--- Rules behind each block (all IDs on a line | score | URL)"
sect C 30
echo
echo "--- WAF blocks with no rule to show (why | URL) - check the raw log for these"
sect U 20
echo
echo "--- Where each rule matched (ID | URL | parameter)"
sect P 40
echo
echo "--- Rules that gave up on a large request (NOT matches, do not skip)"
sect E 20
echo
echo "--- Blocked proxy page requests (blocked by | destination path)"
sect X 20
echo
echo "--- 403s NOT caused by filter rules (reason | URL)"
sect O 15
echo
echo "PROTOCOL  usually a false positive if the URL and users are yours"
echo "ATTACK    check the matches first:  -d RULEID"
echo "RESPONSE  check the server for a real error first"
echo "SCANNER   normally leave on"
echo "OTHER     look it up before skipping"
echo
echo "To recheck after a change, add this time:  \"$(fld "$1" 5)\""
