#!/usr/bin/env bash
# End-to-end check of generated Apache rules in a throwaway httpd container.
# Usage: scripts/e2e-apache.sh OUT_DIR [observe|enforce] [image]
# Client addresses are simulated with X-Forwarded-For via mod_remoteip (test only).
set -euo pipefail
OUT=$(cd "$1" && pwd); MODE=${2:-enforce}; IMAGE=${3:-httpd:2.4}
PORT=${PORT:-18081}; NAME=botreg-e2e-httpd-$$
WORK=$(mktemp -d "$OUT/.e2e.XXXXXX"); chmod 755 "$WORK"
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
cp "$OUT/botreg-apache.conf" "$WORK/"
sed -i 's#^CustomLog "[^"]*" botreg#CustomLog "/usr/local/apache2/logs/botreg.log" botreg#' "$WORK/botreg-apache.conf"
cat > "$WORK/httpd.conf" <<'EOF'
ServerRoot "/usr/local/apache2"
Listen 80
ServerName localhost
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule mime_module modules/mod_mime.so
LoadModule log_config_module modules/mod_log_config.so
LoadModule setenvif_module modules/mod_setenvif.so
LoadModule remoteip_module modules/mod_remoteip.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule dir_module modules/mod_dir.so
User daemon
Group daemon
ErrorLog /proc/self/fd/2
RemoteIPHeader X-Forwarded-For
RemoteIPInternalProxy 172.16.0.0/12 127.0.0.1
DocumentRoot "/usr/local/apache2/htdocs"
<Directory "/usr/local/apache2/htdocs">
    Require all granted
</Directory>
Include /usr/local/apache2/conf/botreg/botreg-apache.conf
EOF
docker run -d --name "$NAME" -p 127.0.0.1:$PORT:80 \
  -v "$WORK/httpd.conf:/usr/local/apache2/conf/httpd.conf:ro" \
  -v "$WORK:/usr/local/apache2/conf/botreg:ro" "$IMAGE" >/dev/null
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null && break; sleep 0.2; done
docker ps -q -f name="$NAME" | grep -q . || { docker logs "$NAME" 2>&1 | tail -5; exit 1; }
docker exec "$NAME" httpd -t 2>&1 | tail -1

fail=0
req() { curl -s -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $1" -A "$2" ${4:+-H "$4"} "http://127.0.0.1:$PORT/${3:-}"; }
expect() { # expect LABEL WANT IP UA [PATH] [HEADER]
  local got; got=$(req "$3" "$4" "${5:-}" "${6:-}")
  if [ "$got" = "$2" ]; then echo "ok   $1 -> $got"; else echo "FAIL $1 -> $got (want $2)"; fail=1; fi
}
GOOG='Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
GPT='Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)'
CHROME='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
YACY='yacybot (/global; amd64 Linux 6.8.0; java 21; Asia/en) http://yacy.net/bot.html'
if [ "$MODE" = enforce ]; then BLOCK=403; DENY=403; else BLOCK=200; DENY=404; fi

expect "real Googlebot (Google range)"    200    66.249.64.1     "$GOOG"
expect "Googlebot via CDN edge (no realip)"  200 104.23.96.16 "$GOOG"
expect "fake Googlebot (other IP)"        $BLOCK 203.0.113.50    "$GOOG"
expect "GPTBot from OpenAI (ai-training)" $BLOCK 104.208.184.193 "$GPT"
expect "scanner UA"                       $BLOCK 192.0.2.5       "Mozilla/5.0 (compatible; acunetix)"
expect "Chrome"                           200    198.51.100.50   "$CHROME"
expect "yacybot (ratelimit: log only)"    200    192.0.2.10      "$YACY"
expect "scanner UA with spoofed botreg_bot_action header" $BLOCK 192.0.2.5 "Mozilla/5.0 (compatible; acunetix)" "" "botreg_bot_action: allow"
expect "fake Googlebot with spoofed botreg_verdict header" $BLOCK 203.0.113.50 "$GOOG" "" "botreg_verdict: verified"

# IP behaviour: scanner addresses are denied on sensitive paths only (missing files answer 404)
expect "scanner address, normal page"     200    192.0.2.66      "$CHROME" ""
expect "scanner address, /.env"           $DENY  192.0.2.66      "$CHROME" ".env"
expect "scanner address, //.git/config"   $DENY  192.0.2.66      "$CHROME" "/.git/config"
expect "scanner address, /%2Eenv"         $DENY  192.0.2.66      "$CHROME" "%2Eenv"
expect "scanner address (IPv6), /.env"    $DENY  2001:db8::66    "$CHROME" ".env"
expect "guessing address, /wp-login.php"  $DENY  192.0.2.68      "$CHROME" "wp-login.php"
expect "other address, /wp-login.php"     404    198.51.100.50   "$CHROME" "wp-login.php"
expect "other address, /.env"             404    198.51.100.50   "$CHROME" ".env"
expect "flag outside the window, /.env"   404    192.0.2.69      "$CHROME" ".env"
expect "heavy address (log only)"         200    192.0.2.67      "$CHROME" ""

echo "--- botreg.log"
docker exec "$NAME" cut -c1-220 /usr/local/apache2/logs/botreg.log
for want in "verdict=verified action=allow" "verdict=impersonator action=block" "claim=yacybot.*action=ratelimit" \
            "GET /.env .*behav=sensitive-path" "GET / .*behav=scanner" "behav=heavy"; do
  docker exec "$NAME" grep -q "$want" /usr/local/apache2/logs/botreg.log \
    && echo "ok   log has: $want" || { echo "FAIL log missing: $want"; fail=1; }
done
exit $fail
