# botreg

[English](README.md) | 繁體中文

以存取記錄為基礎的 bot 登錄庫、身分驗證器與規則產生器。
**先觀察，再執行。**

botreg 不是 WAF，也不是封鎖清單。它從你自己的存取記錄回答四個問題：

1. **誰自稱是 bot？** 把 User-Agent 拿去比對合併後的登錄庫
   （[crawler-user-agents](https://github.com/monperrus/crawler-user-agents)、
   [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt)，以及選用的
   [Cloudflare Radar](https://radar.cloudflare.com/bots)）。
2. **它說的是真的嗎？** 用業者公布的 IP 範圍（Google、Bing、OpenAI、Anthropic、Perplexity、Apple、
   Common Crawl、DuckDuckGo、Automattic／WordPress.com）或正向確認反向 DNS（Google、Bing、Apple、
   Yandex、Baidu、Naver、Shareaholic）
   核對來源 IP。
3. **有哪些是新的？** 還沒有人收錄、但看起來像 bot 的 User-Agent 會進入審查佇列。
4. **這個位址做了什麼？** 送一般瀏覽器 User-Agent 的掃描器什麼也沒自稱，所以 botreg 也依行為標記位址：
   探測 `.env`、`.git`，猜密碼，大多數請求都回 404，或請求量極大。

你的判斷寫在一份規則檔裡，可以編譯成 nginx、Apache、Cloudflare WAF 與 robots.txt 規則。
產生的規則預設是觀察模式：只標記和記錄，不會拒絕請求。

## 為什麼要分「自稱」與「已驗證」

User-Agent 是任意文字。只靠 UA 封鎖，兩頭都會出錯：爬蟲可以冒用 `Googlebot`，而外流的封鎖清單
也可能把你需要的爬蟲擋在門外。botreg 會把每個請求歸入下列其中一種判定：

| 判定           | 意義                                                         | 常見處置     |
|----------------|--------------------------------------------------------------|--------------|
| `verified`     | UA 自稱是可驗證的 bot，而且 IP 證實了這一點                  | 依規則       |
| `impersonator` | UA 自稱是可驗證的 bot，但 IP 否定了這一點                    | **封鎖**     |
| `unverified`   | 身分可以驗證，但缺少判斷所需的資料（未同步、DNS 逾時）       | 依規則       |
| `declared`     | 已知的 bot，但**無法**驗證（見下文）                         | 依規則       |
| `unknown-bot`  | 看起來像 bot、但不在任何登錄庫裡的 UA，會進入審查佇列        | 限速         |
| `browser` / `other` | 從 UA 看不是 bot                                        | 無           |
| `ignored`      | 審查時標為忽略的 UA，或來源位址在忽略清單上                  | 無           |

`impersonator` 是最可靠的訊號，也是最適合自動封鎖的一種。

### 不是每個 bot 都能驗證

登錄庫會為每個 bot 記錄**營運型態**：

- `company`：單一業者在自己的基礎設施上執行（Googlebot、GPTBot），可以驗證。
- `distributed`：許多獨立的營運者執行同一套軟體。典型例子是 **yacybot**。YaCy 是點對點搜尋引擎，
  每個節點都從自己的位址爬取，所以沒有 IP 清單、也沒有反向 DNS 可以核對，更沒有單一業者可以信任或封鎖。
  這類 bot 應該以 IP 為單位處理（限速）。
- `tool`：任何人都能使用的程式庫（`curl`、`python-requests`、Scrapy、無頭瀏覽器）。

`distributed` 與 `tool` 類型的 bot 一律判為 `declared`，不會是 `verified` 或 `impersonator`。

## IP 行為

對 User-Agent 看起來是一般瀏覽器的請求，`analyze` 會以「位址、日」為單位計數：

| 訊號       | 預設門檻（每日）                                       | 判定 |
|------------|--------------------------------------------------------|------|
| `probe`    | 2 次請求訪客不會要的路徑（`.env`、`.git`、`phpinfo.php`、備份壓縮檔、使用者列舉等） | `scanner` |
| `login`    | 20 次請求 `wp-login.php` 或 `xmlrpc.php`                | `scanner` |
| `notfound` | 至少 20 次請求且一半回 404                              | 要搭配其他訊號才算 `scanner` |
| `many-uas` | 5 種不同的瀏覽器 UA                                     | 只當輔助訊號（行動網路會共用位址） |
| `heavy`    | 1000 次請求                                             | `heavy` |

報告會在「Browser-UA addresses flagged by behaviour」列出被標記的位址，`botreg behaviour` 則列出
`generate` 會用到的位址。預設值來自三個 WordPress 網站 14 天的記錄（約 180 萬次請求）。路徑與門檻放在
[`botreg/data/behaviour.toml`](botreg/data/behaviour.toml)：複製一份修改後，`analyze` 與 `generate`
都要加上 `--behaviour FILE`。

產生的規則只採用最近 7 個有資料的日子裡被標記的位址（`[behaviour] window_days`），因為住宅網路的位址
會換給別人用。規則從不封鎖整個位址：

- `scanner` 位址只在敏感路徑上被拒絕（`behaviour.scanner = "block"`）。之後拿到這個位址的真實訪客
  仍然可以正常瀏覽網站。
- `heavy` 位址有自己的寬鬆限速，每秒 2 次、突發 100 次（`behaviour.heavy = "ratelimit"`）。Apache
  沒有內建限速，只會記錄。

和其他規則一樣，要用 `--enforce` 產生才會真的拒絕請求。忽略清單上的位址不會被列入。

## 安裝

需要 Python 3.11 以上，沒有任何相依套件。

```sh
pip install .            # 或直接執行 python -m botreg ...
```

## 快速上手

```sh
botreg sync                                   # 抓取資料來源與 IP 範圍
botreg analyze /var/log/nginx/access.log*     # 分類、寫入歷史資料、未知的 UA 進佇列
botreg review                                 # 逐一判斷未知的 UA（b/h/i/s）
botreg init policy.toml                       # 產生範例規則檔，再依需求修改
botreg generate --policy policy.toml -o out/  # 為每個目標產生觀察模式的規則
# 部署後觀察 botreg.log 一週，再執行：
botreg generate --policy policy.toml -o out/ --enforce
```

其他指令：`botreg show NAME`、`botreg check --ua ... --ip ...`、`botreg stats --days 30`、
`botreg behaviour --days 7`、`botreg sources`、`botreg review --list` / `--mark ID --as bot|human|ignore`。

自家的監控與辦公室網路，流量可能比真實訪客還大。把它們加進忽略清單後，`analyze` 會把這些位址排除在
所有統計、審查佇列與 IP 行為規則之外（已記錄的歷史不會改變）：

```sh
botreg ignore-ip add 203.0.113.7 2001:db8:10::/48 --note "uptime monitor"
botreg ignore-ip list
botreg ignore-ip remove 203.0.113.7
```

建議每天執行 `sync`，並對輪替後的記錄檔執行 `analyze`，例如用 systemd timer：

```ini
# /etc/systemd/system/botreg.service
[Service]
Type=oneshot
Environment=BOTREG_DB=/var/lib/botreg/registry.sqlite
ExecStart=/usr/local/bin/botreg sync
ExecStart=/usr/local/bin/botreg analyze /var/log/nginx/access.log.1

# /etc/systemd/system/botreg.timer
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
```

`analyze` 會記住每個已讀取過的檔案（路徑、inode、大小與修改時間），同一個檔案執行兩次不會重複計算。

## 規則檔

```toml
mode = "observe"

[defaults]
impersonator = "block"
unknown_bot  = "ratelimit"
declared     = "allow"

[categories]
search-engine = "allow"
ai-training   = "block"
seo           = "ratelimit"
scanner       = "block"

[bots]
yacybot = "ratelimit"

[ratelimit]
rate  = "30r/m"
burst = 20

[behaviour]
window_days = 7
scanner     = "block"      # 只限敏感路徑；"allow" 只記錄
heavy       = "ratelimit"  # "allow" 只記錄
heavy_rate  = "2r/s"
heavy_burst = 100
```

處置有 `allow`、`ratelimit`、`challenge` 與 `block` 四種。優先順序是 `[bots]` 的設定最高，其次是
`[categories]`，最後才是 `defaults.declared`。執行 `botreg init` 可以取得附完整註解的範例。

## 輸出目標

| 目標       | 檔案                                     | 說明 |
|------------|------------------------------------------|------|
| nginx      | `botreg-http.conf`、`botreg-server.conf` | 以 `geo` 比對公布的 IP 範圍來偵測冒名。觀察模式下 `limit_req` 以 dry run 執行。`challenge` 會降級為限速。含 IP 行為規則。 |
| Apache 2.4 | `botreg-apache.conf`                     | 使用 `SetEnvIf` / `SetEnvIfExpr -R`。Apache 核心沒有限速功能，`ratelimit` 只會標記與記錄（可把 `botreg.log` 交給 fail2ban、mod_qos 或 mod_evasive 處理）。含 IP 行為規則，`heavy` 只記錄。 |
| Cloudflare | `botreg-cloudflare.json`                 | Rulesets API 格式的 JSON，包含自訂規則與一條限速規則。使用 `cf.client.bot` 與 `cf.verified_bot_category`。冒名偵測規則需要 Radar 資料。 |
| robots.txt | `robots-botreg.txt`                      | 只列出被封鎖的 AI 類 bot。這只是請求，不具強制力，因此與伺服器規則分開。 |

部署時要注意的地方（都已在端對端測試中驗證）：

- **nginx**：`botreg-server.conf` 要 include 在已經有自己 `access_log` 的 `server {}` 區塊裡。
  區塊內的 `access_log` 會取代從 `http {}` 繼承的設定。以 `return` 結束的 location 不會套用 `limit_req`，
  因為 `return` 在 preaccess 階段之前就結束了請求。如果前面有反向代理或 CDN，要先設定好 `realip`。
- **Apache**：如果前面有反向代理或 CDN，要先設定好 `mod_remoteip`。`-R` 檢查的是這個模組提供的位址。
  0.2.0 以前產生的規則，可以被名稱與 botreg 變數相同的請求標頭繞過，請重新產生。
- **Cloudflare**：這個目標不產生 IP 行為規則。觀察模式使用的 `log` 動作只有 Enterprise 方案可用。其他方案可以把這些運算式拿來當
  Security Analytics 的篩選條件。免費方案只能有一條限速規則（週期 10 秒）。`contains` 無法判斷字詞邊界，
  所以少於 5 個字元的字串不會放進規則。
- nginx 與 Apache 只能偵測有公布 IP 範圍的 bot 是否被冒名。只能靠反向 DNS 驗證的 bot（Yandex、Baidu、
  Shareaholic）由 `botreg analyze` 離線驗證。

加上 `--scope actionable` 會略過那些已允許、而且不會被更嚴格規則抓到的 bot，nginx 與 Apache 的設定檔會比較小。

## 資料來源與授權

| 來源 | 授權 | botreg 的用法 |
|------|------|---------------|
| crawler-user-agents | MIT | UA 樣式、標籤、Web Bot Auth 目錄 |
| ai.robots.txt | MIT | AI 爬蟲名稱、robots.txt 名稱、用途 |
| 業者公布的 IP 清單 | 為驗證用途而公布 | 在 sync 時抓取 |
| Cloudflare Radar | **CC BY-NC 4.0** | 選用；以你自己的權杖（`CLOUDFLARE_API_TOKEN`）抓取，只存在本機資料庫，不會再散布 |

商業使用者需要自行判斷 Radar 的授權是否適用。沒有權杖時，botreg 只使用 MIT 授權的資料來源。

## 隱私

存取記錄含有 IP 位址，在許多法域屬於個人資料。botreg 把所有資料存在本機的 SQLite 檔案，除了驗證用的 DNS
查詢之外，不會傳送任何資料出去。`--truncate-ips` 會讓審查佇列只存 /24 與 /48 前綴，不存完整位址。
PTR 快取（7 天）與 IP 行為資料表會保存完整位址（規則需要用到）。請勿把真實記錄提交進版本庫；測試資料只使用文件專用位址（RFC 5737、RFC 3849）
與公開的爬蟲位址。

## 限制

- 使用真實瀏覽器 User-Agent、透過住宅代理連線，而且每個位址只送一兩次請求的爬蟲，以位址為單位的訊號抓不到。
- Web Bot Auth 的簽章放在請求標頭裡，存取記錄不會記下來。使用這種機制的 bot 會記為 `declared`。
- botreg 絕不會去抓 User-Agent 裡出現的網址。那些內容由攻擊者控制，去抓取等於讓任何用戶端都能操控你的伺服器。

## 開發

```sh
python3 -m unittest discover -s tests -t .      # 單元測試與 golden 檔測試，不需連網
UPDATE_GOLDEN=1 python3 -m unittest tests.test_policy   # 輸出有預期中的變更時更新 golden 檔
scripts/fixture-db.py /tmp/fx.sqlite                    # 建立離線登錄庫，供端對端測試使用
botreg --db /tmp/fx.sqlite generate --target nginx apache --enforce -o /tmp/out
scripts/e2e-nginx.sh /tmp/out enforce                   # 在 Docker 裡用真正的 nginx 測試
scripts/e2e-apache.sh /tmp/out enforce                  # 在 Docker 裡用真正的 httpd 測試
```

人工整理的驗證資料放在 `botreg/data/verifiers.toml`。在這裡新增資料時，必須附上業者公開的來源。
請勿加入共用雲端的反向 DNS 網域字尾（例如 `googleusercontent.com`），因為任何客戶的虛擬機器都會拿到這類名稱。

## 授權

MIT
