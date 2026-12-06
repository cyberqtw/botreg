#!/usr/bin/env bash
# End-to-end check of generated nginx rules in a throwaway container.
# Usage: scripts/e2e-nginx.sh OUT_DIR [observe|enforce] [image]
# OUT_DIR must hold botreg-http.conf and botreg-server.conf from `botreg generate --target nginx`.
# Client addresses are simulated with X-Forwarded-For (realip trusts everything inside the test only).
set -euo pipefail
OUT=$(cd "$1" && pwd); MODE=${2:-enforce}; IMAGE=${3:-nginx:stable-bookworm}
PORT=${PORT:-18080}; NAME=botreg-e2e-nginx-$$
WORK=$(mktemp -d "$OUT/.e2e.XXXXXX"); chmod 755 "$WORK"; trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
cp "$OUT/botreg-http.conf" "$OUT/botreg-server.conf" "$WORK/"
sed -i 's#^access_log .* botreg #access_log /var/log/nginx/botreg.log botreg #' "$WORK/botreg-server.conf"
cat > "$WORK/nginx.conf" <<'EOF'
pcre_jit on;
events {}
http {
    include /etc/nginx/botreg/botreg-http.conf;
    server {
        listen 80;
        set_real_ip_from 0.0.0.0/0;
        set_real_ip_from ::/0;
        real_ip_header X-Forwarded-For;
        access_log /var/log/nginx/access.log;
        include /etc/nginx/botreg/botreg-server.conf;
        # a real content handler: `return` ends the request before limit_req runs
        location / { root /usr/share/nginx/html; try_files /index.html =404; }
    }
}
EOF
docker run -d --name "$NAME" -p 127.0.0.1:$PORT:80 \
  -v "$WORK/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$WORK:/etc/nginx/botreg:ro" "$IMAGE" >/dev/null
for _ in $(seq 50); do curl -fs -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null && break; sleep 0.2; done
docker ps -q -f name="$NAME" | grep -q . || { docker logs "$NAME" 2>&1 | tail -5; exit 1; }
docker exec "$NAME" nginx -t 2>&1 | tail -1

fail=0
req() { curl -s -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $1" -A "$2" "http://127.0.0.1:$PORT/${3:-}"; }
expect() { # expect LABEL WANT IP UA [PATH]
  local got; got=$(req "$3" "$4" "${5:-}")
  if [ "$got" = "$2" ]; then echo "ok   $1 -> $got"; else echo "FAIL $1 -> $got (want $2)"; fail=1; fi
}
GOOG='Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
GPT='Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)'
CHROME='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
CUBOT='Mozilla/5.0 (Linux; Android 10; CUBOT X30) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36'
YACY='yacybot (/global; amd64 Linux 6.8.0; java 21; Asia/en) http://yacy.net/bot.html'
if [ "$MODE" = enforce ]; then BLOCK=403; else BLOCK=200; fi

expect "real Googlebot (Google range)"      200      66.249.64.1    "$GOOG"
expect "Googlebot via CDN edge (no realip)"  200 104.23.96.16 "$GOOG"
expect "fake Googlebot (other IP)"          $BLOCK   203.0.113.50   "$GOOG"
expect "GPTBot from OpenAI (ai-training)"   $BLOCK   104.208.184.193 "$GPT"
expect "scanner UA"                         $BLOCK   192.0.2.5      "Mozilla/5.0 (compatible; acunetix)"
expect "Chrome"                             200      198.51.100.50  "$CHROME"
expect "CUBOT phone (not a bot)"            200      198.51.100.51  "$CUBOT"

# IP behaviour: scanner addresses are denied on sensitive paths only
expect "scanner address, normal page"       200      192.0.2.66     "$CHROME" ""
expect "scanner address, /.env"             $BLOCK   192.0.2.66     "$CHROME" ".env"
expect "scanner address, //.git/config"     $BLOCK   192.0.2.66     "$CHROME" "/.git/config"
expect "scanner address, /%2Eenv"           $BLOCK   192.0.2.66     "$CHROME" "%2Eenv"
expect "scanner address (IPv6), /.env"      $BLOCK   2001:db8::66   "$CHROME" ".env"
expect "guessing address, /wp-login.php"    $BLOCK   192.0.2.68     "$CHROME" "wp-login.php"
expect "other address, /wp-login.php"       200      198.51.100.50  "$CHROME" "wp-login.php"
expect "other address, /.env"               200      198.51.100.50  "$CHROME" ".env"
expect "flag outside the window, /.env"     200      192.0.2.69     "$CHROME" ".env"

codes=""; for _ in $(seq 150); do codes+="$(req 192.0.2.67 "$CHROME") "; done
n429=$( (grep -o 429 <<<"$codes" || true) | wc -l)
if [ "$MODE" = enforce ]; then
  [ "$n429" -gt 0 ] && echo "ok   heavy address 150 req -> $n429 x 429" || { echo "FAIL heavy address never limited"; fail=1; }
else
  [ "$n429" -eq 0 ] && echo "ok   heavy address 150 req -> none rejected (dry run)" || { echo "FAIL dry run rejected heavy"; fail=1; }
fi

codes=""; for _ in $(seq 30); do codes+="$(req 192.0.2.10 "$YACY") "; done
n429=$( (grep -o 429 <<<"$codes" || true) | wc -l)
if [ "$MODE" = enforce ]; then
  [ "$n429" -gt 0 ] && echo "ok   yacybot 30 req/IP -> $n429 x 429" || { echo "FAIL yacybot never limited"; fail=1; }
  codes=""; for _ in $(seq 30); do codes+="$(req 198.51.100.60 "$CHROME") "; done
  grep -q 429 <<<"$codes" && { echo "FAIL Chrome was rate limited"; fail=1; } || echo "ok   Chrome 30 req -> never limited"
else
  [ "$n429" -eq 0 ] && echo "ok   yacybot 30 req/IP -> none rejected (dry run)" || { echo "FAIL dry run rejected"; fail=1; }
fi

echo "--- botreg.log (sample)"
docker exec "$NAME" sh -c 'sort -u -t" " -k1,1 /var/log/nginx/botreg.log | cut -c1-220'
if [ "$MODE" = observe ]; then
  docker exec "$NAME" grep -q 'limit=REJECTED_DRY_RUN' /var/log/nginx/botreg.log \
    && echo "ok   dry-run rejections logged" || { echo "FAIL no dry-run entries"; fail=1; }
fi
for want in "GET /.env .*behav=sensitive-path" "GET / .*behav=scanner" "behav=heavy"; do
  docker exec "$NAME" grep -q "$want" /var/log/nginx/botreg.log \
    && echo "ok   log has: $want" || { echo "FAIL log missing: $want"; fail=1; }
done
exit $fail
