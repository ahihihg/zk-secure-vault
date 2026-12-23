# ZK-Vault Drive

**Một chiếc chìa khoá (`ZKV1-…`) = Một ổ đĩa đám mây riêng tư, mã hoá đầu-cuối 100% tại trình duyệt.**

**ZK-Vault Drive** là nền tảng lưu trữ và chia sẻ tài liệu hoạt động theo mô hình **Zero-Knowledge** *(máy chủ chỉ lưu bản mã, hoàn toàn không đọc được tên tệp, nội dung hay cấu trúc thư mục)* và **Zero-Dependency** *(toàn bộ ứng dụng không cài bất kỳ thư viện `npm` bên thứ ba nào)*. Không cần đăng ký tài khoản, mặc định **0 byte `localStorage`** *(chỉ lưu tạm key & thư mục hiện tại trong `sessionStorage` để F5 không mất phiên và tự xoá khi đóng tab/Đóng kho; hỗ trợ tuỳ chọn opt-in **Sổ kho mã hoá cục bộ `0x09`** bảo vệ bằng WebAuthn PRF hoặc mã PIN PBKDF2-HMAC-SHA256 310.000 vòng)*.

> **Mới làm quen với các từ chuyên môn mật mã hoặc web?** Mở nhanh [Từ điển Thuật ngữ Kỹ thuật](docs/00-tu-dien-thuat-ngu.md) bất cứ lúc nào để xem giải thích bằng ngôn ngữ đời thường kèm vị trí dùng trong code.

```text
1. Khởi tạo kho ──► Trình duyệt sinh Master Key ZKV1-… (256-bit) ──► Tạo thư mục / Soạn .txt / Tải tệp ≤ 2 GB (chia khối 4 MB)
2. Dán khoá     ──► Giải mã tức thì bản đồ cây thư mục tại máy   ──► Xem trước Ảnh & PDF / So sánh phiên bản / Chia sẻ #s=… / Nhận tệp #d=…
```

---

## Tính năng nổi bật

### 1. Lưu trữ & Quản lý dạng Cloud Drive
- **Giao diện sáng xanh bầu trời (Sky-Blue Light/Dark) & Đáp ứng di động:** Chuyển đổi tức thì giữa **Lưới (Grid)** và **Danh sách (List)**, bộ lọc theo loại tệp (`Thư mục`, `Văn bản`, `Ảnh`, `PDF`, `Khác`), modal bắt buộc sao chép key 1 lần khi tạo kho mới, off-canvas drawer và thanh điều hướng đáy 4 nút trên di động.
- **Tệp lớn tới nhiều GB không tràn RAM:** Hỗ trợ mặc định **≤ 2 GB / tệp**, **≤ 5 GB / kho**, tối đa **2.000 tệp / kho**. Tệp được cắt thành từng khối `4 MB` (`0x04` — *STREAM AEAD: mã hoá theo từng mảnh có chỉ số thứ tự để tải đa luồng và chống tráo/cắt khối*), tải lên **6 luồng song song** qua shared worker pool đa tệp (`MAX_CHUNK_RETRIES = 4`) và tải xuống **4 luồng song song** ghi thẳng ra đĩa qua `showSaveFilePicker` *(hoặc tự động dùng Blob Fallback ≤ 250 MB trên trình duyệt chưa hỗ trợ)*.
- **Đầy đủ thao tác tệp & thư mục:** Tạo thư mục lồng nhiều cấp, tải cả thư mục từ máy (`webkitdirectory`), kéo-thả, tạo/xem/sửa trực tiếp tệp văn bản (`.txt`, `.md`, `.json`, …), đổi tên/di chuyển **tức thì (0 ms)** không cần sao chép dữ liệu trên S3.
- **Chọn nhiều mục & Tải `.zip` truyền luồng:** Tích chọn nhiều tệp/thư mục để tải gộp thành 1 tệp `.zip` (*Streaming ZIP* ghi trực tiếp ra đĩa, hỗ trợ UTF-8 tiếng Việt và ZIP64), di chuyển hàng loạt hoặc xoá mềm hàng loạt.
- **Thùng rác (Soft Delete) 30 ngày:** Tệp/thư mục bị xoá được giữ trong Thùng rác tối đa `30 ngày` trước khi tự huỷ để có thể khôi phục; đồng thời tự động thu hồi mọi liên kết chia sẻ gắn với nhánh bị xoá.
- **Sổ kho mã hoá cục bộ (`0x09` — Opt-in):** Lưu tối đa `50` kho ngay trên trình duyệt (`localStorage['zkv_local_keyring_v1']`) khi người dùng chủ động bấm **Lưu máy**, bảo vệ bằng **WebAuthn PRF** *(PIN/Vân tay thiết bị)* hoặc **Mã PIN PBKDF2-HMAC-SHA256 (310.000 vòng)**; server không bao giờ thấy tên gợi nhớ hay key.

### 2. Lịch sử Phiên bản, So sánh Diff & Tìm kiếm Thông minh
- **Lịch sử phiên bản tệp:** Giữ tối đa `10` phiên bản cũ cho mỗi tệp; hỗ trợ khôi phục bản cũ không làm mất bản hiện tại và tự động dọn khối rác khi xoá bản cũ.
- **So sánh khác biệt văn bản (Side-by-Side Diff):** Dùng thuật toán **LCS Dynamic Programming** *(tìm chuỗi dòng chung dài nhất)* và tự động chuyển sang **Myers `O((N+M)D)`** cho tệp dài, tô sáng từng từ tiếng Việt thay đổi và tính `%` tương đồng.
- **Tìm kiếm mờ tiếng Việt & Đề xuất Mở gần đây:** Chuẩn hoá bỏ dấu NFD, khớp chịu lỗi gõ sai nhờ **khoảng cách Damerau–Levenshtein** (ví dụ gõ `"kehocah"` vẫn ra `ke-hoach.txt`), và xếp hạng khu vực **Mở gần đây** bằng công thức **Frecency** *(kết hợp tần suất và độ mới theo thời gian)* được mã hoá kín trong `<id>.zkv` (tối đa `20` mục).

### 3. Chia sẻ Tệp & Thư mục, Hòm nhận tệp & Bảo mật Chủ động
- **Chia sẻ tệp (`#s=…`) & thư mục 3 chế độ quyền:** Phần khoá chia sẻ `shareKey` nằm sau dấu `#` (*URL fragment — trình duyệt không bao giờ gửi lên HTTP server*). Riêng **thư mục** hỗ trợ 3 quyền: **Chỉ đọc (`ro`)** tự động đồng bộ qua `PUT /api/share`, **Chỉ nhận tệp (`drop`)** tạo kênh `#d=…` một chiều, và **Đọc & gửi thêm (`rw`)** *(gói `0x06` nhúng kênh `drop` ECIES cho phép người nhận vừa xem/tải `.zip` vừa gửi thêm tệp vào hàng đợi duyệt của chủ kho)*.
- **Trung tâm quản lý chia sẻ (Share Dashboard):** Tập trung toàn bộ liên kết tệp & thư mục đang hoạt động để lọc, sao chép hoặc thu hồi đồng loạt (`DELETE /api/shares`).
- **Hòm nhận tệp một chiều (`#d=…` — Drop Box):** Dùng mật mã bất đối xứng **ECIES trên đường cong ECDH P-256** (`0x07`/`0x08`) cho phép người ngoài gửi tệp bí mật vào một thư mục chỉ định mà **không đọc được** bất kỳ dữ liệu nào trong kho hay bài nộp của người khác; chủ kho xem trước rồi bấm **Nhập vào kho** hoặc **Từ chối**.
- **Xem trước an toàn (Safe Preview) & Xác nhận 2 bước:** Kiểm chứng **magic bytes** *(chữ ký nhị phân đầu tệp)* để chặn tệp HTML/JS giả mạo `.pdf`/`.png`; các thao tác nguy hiểm (Xoá kho, Dọn sạch thùng rác, Thu hồi tất cả, Xoá sổ kho) đều đòi hỏi bấm xác nhận 2 lần trong 5 giây.

---

## Yêu cầu & Hướng dẫn Chạy thử

- **Yêu cầu duy nhất:** `Node.js >= 22.5.0` (bộ kiểm thử mặc định không cần cài đặt gói ngoài; dự án không cần chạy `npm install`).
- **Kiến trúc lưu trữ Hybrid toàn thời gian** *(phối hợp 2 nơi lưu theo thế mạnh)*:
  - **SQLite** (`data/vault.db`, chế độ WAL): chỉ lưu *metadata* *(siêu dữ liệu như thời gian tạo, thời hạn tự huỷ TTL, phiên bản chống ghi đè, chỉ số khối `committed`, bản đồ chia sẻ, hòm nhận & hàng đợi xoá S3 bền vững)* qua **9 bảng**: `secrets`, `vault_meta`, `secret_chunks`, `shares`, `share_blobs`, `drops`, `drop_items`, `drop_blobs` và `pending_s3_deletes`.
  - **S3 / MinIO** (bucket `zk-vault`): lưu 100% các gói đã mã hoá theo cấu trúc **phẳng hoàn toàn**: `<id>.zkv` (`0x05`), `<id>/<blobId>/<index>.part` (`0x04`), `shares/<shareId>.zks` (`0x06`), `drops/<dropId>.zkd` (`0x08`) và `drops/<dropId>/items/<itemId>.zke` (`0x07`). *(Gói `0x09` Local Keyring chỉ nằm trên trình duyệt khi opt-in.)*

### Cách 1: Dùng Docker Desktop (khuyên dùng — 1 lệnh duy nhất)
Mở Docker Desktop, sau đó chạy tại thư mục dự án:
```bash
npm start
# hoặc: node src/server.js
```
Server tự kiểm tra MinIO cục bộ; nếu chưa chạy sẽ tự gọi `docker compose up -d` *(ràng buộc cổng an toàn chỉ trên máy cục bộ `127.0.0.1:9000` & `127.0.0.1:9001`)*, tạo bucket `zk-vault` và mở web tại **`http://127.0.0.1:8787`**.

### Cách 2: Không cần Docker Desktop — dùng `minio.exe` (Windows, nhẹ RAM)
1. Tải tệp thực thi đơn lẻ `minio.exe` từ trang chính thức MinIO (`https://dl.min.io/server/minio/release/windows-amd64/minio.exe`) về ví dụ `C:\minio\minio.exe`.
2. Cửa sổ PowerShell 1 — bật MinIO cục bộ:
   ```powershell
   $env:MINIO_ROOT_USER="minioadmin"
   $env:MINIO_ROOT_PASSWORD="minioadmin"
   C:\minio\minio.exe server .\data\minio --console-address ":9001"
   ```
3. Cửa sổ PowerShell 2 — bật server ZK-Vault (tắt tự gọi Docker):
   ```powershell
   $env:AUTO_START_MINIO="0"
   node src/server.js
   ```

### Cách 3: Kết nối Cloudflare R2 hoặc Amazon S3 từ xa
Vì `src/s3.js` tự cài đặt thuật toán ký chuẩn **AWS Signature Version 4 (`AWS4-HMAC-SHA256`)**, bạn có thể trỏ thẳng tới bucket trên đám mây (tự động bỏ qua Docker khi `S3_ENDPOINT` là máy chủ từ xa):
```powershell
$env:AUTO_START_MINIO="0"
$env:S3_ENDPOINT="https://<ACCOUNT_ID>.r2.cloudflarestorage.com"
$env:S3_BUCKET="zk-vault"
$env:S3_REGION="auto"
$env:S3_ACCESS_KEY="<R2_ACCESS_KEY_ID>"
$env:S3_SECRET_KEY="<R2_SECRET_ACCESS_KEY>"
node src/server.js
```

### Bảng biến môi trường cấu hình

| Biến môi trường | Mặc định | Ý nghĩa |
|---|---|---|
| `PORT` / `HOST` | `8787` / `127.0.0.1` | Cổng và địa chỉ lắng nghe HTTP của Node.js server |
| `MAX_FILE_MB` / `MAX_VAULT_MB` | `2048` (2 GB) / `5120` (5 GB) | Hạn mức dung lượng tối đa cho 1 tệp và cho toàn bộ 1 kho |
| `MAX_GLOBAL_MB` / `MAX_ORPHAN_MB` | `51200` (50 GB) / `10240` (10 GB) | Trần tổng dung lượng toàn server và tổng khối tải dở chưa gắn kho (`0` = không giới hạn) |
| `MAX_DROP_MB` / `MAX_DROP_UNSUBMITTED_BLOBS` / `DROP_ORPHAN_TTL_SECONDS` | `1024` (1 GB) / `10` / `7200` (2 giờ) | Trần dung lượng mỗi hòm nhận tệp, số tệp tải dở tối đa và thời gian tự dọn tệp tải dở trong hòm nhận |
| `MAX_UPLOAD_MB_PER_HOUR` | `10240` (10 GB) | Hạn mức tổng dung lượng tải lên mỗi giờ trên từng địa chỉ IP (`0` = không giới hạn) |
| `AUTO_START_MINIO` | Tự bật khi endpoint là local | Đặt `0` để không tự chạy `docker compose up -d` |
| `S3_ENDPOINT` / `S3_BUCKET` / `S3_REGION` | `http://127.0.0.1:9000` / `zk-vault` / `us-east-1` | Địa chỉ dịch vụ S3/MinIO, tên bucket và vùng (với R2 dùng `auto`) |
| `S3_ACCESS_KEY` / `S3_SECRET_KEY` | `MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD` (`minioadmin`) | Thông tin xác thực vào S3/MinIO |
| `S3_TIMEOUT_MS` | `30000` (30 giây) | Thời gian chờ tối đa cho mỗi yêu cầu mạng tới S3 (`AbortSignal.timeout`) |
| `TRUST_PROXY` | `0` (tắt) | Đặt `1` khi chạy sau Reverse Proxy (Nginx/Caddy/Cloudflare) để lấy IP thật |
| `TRUST_PROXY_HEADER` / `TRUST_PROXY_HOPS` | *(trống)* / `1` | Header proxy tin cậy do proxy ghi đè cứng (vd `CF-Connecting-IP`, `X-Real-IP`); hoặc số hop tin cậy tính từ phải sang trái trong `X-Forwarded-For` |
| `MAX_RATE_BUCKETS` | `50000` | Số lượng phần tử tối đa của bảng đếm Rate Limit trong RAM để chống OOM |
| `S3_DELETE_CONCURRENCY` / `S3_DELETE_RETRY_BASE_MS` | `16` / `5000` (5 giây) | Số luồng xoá S3/MinIO song song tối đa và độ trễ backoff gốc (mũ 2, tối đa 1 giờ) của hàng đợi bền vững `pending_s3_deletes` |
| `READY_CACHE_MS` | `3000` (3 giây) | Thời gian đệm kết quả kiểm tra S3 `headBucket()` cho endpoint `GET /api/ready` |
| `NODE_ENV` | *(trống)* | Đặt `production` để siết cấu hình: chặn credential S3 mặc định (`minioadmin`), ẩn chi tiết lỗi 500, tự bật HSTS và access log |
| `ENABLE_HSTS` / `HSTS_MAX_AGE_SECONDS` | `1` ở production / `31536000` | Gửi header `Strict-Transport-Security` (`0` để tắt khi không terminate TLS qua HTTPS) |
| `ACCESS_LOG` | `1` ở production | Ghi log HTTP dạng JSON có cấu trúc (`X-Request-Id`, `method`, `path`, `status`, `durationMs`, không log token/secret) |
| `HTTP_KEEP_ALIVE_TIMEOUT_MS` / `HTTP_HEADERS_TIMEOUT_MS` / `HTTP_REQUEST_TIMEOUT_MS` | `61000` / `65000` / `120000` | Timeout kết nối HTTP để tránh `502` sau Reverse Proxy và chống treo socket |
| `SHUTDOWN_TIMEOUT_MS` | `15000` (15 giây) | Thời gian chờ tối đa khi nhận `SIGTERM`/`SIGINT` để xả `pending_s3_deletes` và đóng SQLite sạch |

### Cách 4: Chạy bằng Docker (Production + Reverse Proxy Caddy TLS)
Sao chép [`.env.example`](.env.example) thành `.env`, đổi `S3_ACCESS_KEY`/`S3_SECRET_KEY` (khác `minioadmin`, secret ≥ 8 ký tự), sau đó khởi chạy từ [`docker-compose.prod.yml`](docker-compose.prod.yml) (kèm tuỳ chọn `--profile minio` và `--profile caddy` dùng [`Caddyfile.example`](Caddyfile.example) tự cấp HTTPS và chặn công khai `/api/ready`):
```bash
docker compose -f docker-compose.prod.yml --profile minio --profile caddy up -d --build
```
Hoặc build trực tiếp container ứng dụng từ [`Dockerfile`](Dockerfile):
```bash
docker build -t zk-secure-vault .
docker run -d --name zk-vault --env-file .env -p 127.0.0.1:8787:8787 -v zk_data:/app/data zk-secure-vault
```

> **Lưu ý về trình duyệt:** Tính năng ghi thẳng khối giải mã ra đĩa (`showSaveFilePicker`) hoạt động trên **Chrome / Edge** ở `http://127.0.0.1`, `http://localhost` hoặc `https://...`. Các trình duyệt chưa hỗ trợ API này (như Firefox/Safari) tự động chuyển sang tải bằng Blob cho tệp/ZIP `≤ 250 MB`.

![Không gian làm việc của ZK-Vault Drive](docs/screenshot-send.png)

![Mở kho và tìm kiếm theo đường dẫn thư mục](docs/screenshot-open.png)

---

## Điều gì khiến nó là "Zero-Knowledge Drive"?

| Trình duyệt (Client) giữ — RAM (+ `sessionStorage` F5 / `0x09` opt-in) | Server & S3 giữ — Chỉ là dữ liệu mù |
|---|---|
| Key gốc `K` 32 byte (hiển thị dạng `ZKV1-…`; tạm giữ trong `sessionStorage` khi mở tab để F5 không mất phiên, xoá khi đóng tab/Đóng kho) | `id` = ảnh băm một chiều SHA-256 của `authKey` |
| `encKey` (dẫn xuất từ `K`) giải mã bản đồ kho, **không bao giờ rời máy** | `<id>.zkv` (`0x05`) — bản đồ cây thư mục, `versions[]`, `recentAccess[]`, `fileShares[]`, `folderShares[]`, `folderDrops[]` & `trash[]` đã mã hoá |
| `fileKey` 32 byte riêng cho từng tệp và từng phiên bản cũ | `<id>/<blobId>/<i>.part` (`0x04`) — các khối nhị phân phẳng ngang hàng (≤ 4 MB) |
| `shareKey` trong `#s=…`, `dropToken` trong `#d=…`, `privKey` ECDH P-256, và gói `0x09` Local Keyring (chỉ `localStorage` khi opt-in) | `shares/<shareId>.zks` (`0x06`), `drops/<dropId>.zkd` (`0x08`) & `drops/<dropId>/items/<itemId>.zke` (`0x07`) |
| Tên thư mục, tên tệp, nội dung rõ, từ khoá tìm kiếm mờ & kết quả Diff | `manifest_version` (CAS chống ghi đè `409`), kích thước khối, `pending_s3_deletes`, thời điểm tự huỷ TTL (mặc định `0` = không tự huỷ) |

---

## Cấu trúc mã nguồn

```text
src/
├── crypto.js     (2.203 dòng)  HKDF + STREAM (0x04) + Drive (0x05) + Share ro/rw (0x06) + Drop ECIES (0x07/0x08) + Keyring (0x09)
├── keycode.js      (178 dòng)  Mã hoá / giải mã chuỗi ZKV1-… (Base64URL chuẩn tắc 43 ký tự)
├── zip.js          (522 dòng)  Đóng gói Streaming ZIP (STORE + CRC-32 IEEE 802.3 + UTF-8 + ZIP64) & Multi-Select
├── diff.js         (418 dòng)  So sánh văn bản LCS DP + Myers O((N+M)D) + Inline Token Diff tiếng Việt
├── search.js       (436 dòng)  Tìm kiếm mờ tiếng Việt (NFD + Damerau–Levenshtein + Fuzzy) & xếp hạng Frecency
├── s3.js           (222 dòng)  Client S3/MinIO/R2 thuần Node.js (AWS4-HMAC-SHA256 + headBucket + Prod Guard)
└── server.js     (3.421 dòng)  HTTP API + 9 bảng SQLite + Framed Body + CAS 409 + Quotas 507 + Outbox + Hardening
public/
├── index.html    (1.206 dòng)  Giao diện Drive Sky-Blue, Key Modal, Keyring (0x09), Diff, Share (#s=…), Drop (#d=…), Trash
├── app.js        (8.333 dòng)  Logic phía trình duyệt (6 luồng upload, 4 luồng download, sessionStorage F5, 0x09 opt-in)
├── style.css     (3.874 dòng)  Thiết kế giao diện sáng xanh bầu trời & Dark Mode, responsive mobile, chặt CSP
├── fonts.css       (180 dòng)  Khai báo font cục bộ phục vụ offline
└── favicon.svg       (7 dòng)  Biểu tượng trang web
test/
├── keycode.test.js  (11 test)  Định dạng key ZKV1-…, kiểm tra bit đệm và lỗi đầu vào
├── crypto.test.js   (25 test)  HKDF, 0x04..0x08, Versions, Frecency, Trash, Local Keyring 0x09 & Folder Share rw
├── zip.test.js       (4 test)  CRC-32 IEEE 802.3, Streaming ZIP UTF-8, thư mục rỗng, chống path traversal, Multi-Select
├── diff.test.js      (4 test)  Chuỗi rỗng, LCS DP, Inline Token Diff tiếng Việt & Myers O((N+M)D)
├── search.test.js    (4 test)  Chuẩn hoá NFD, Damerau–Levenshtein, Fuzzy đa từ khoá & Frecency Ranking
├── server.test.js   (26 test)  API kho, Framed 600 blob, Quota 507, Proxy IP, CAS 409, Outbox, P1 Hardening, Share rw
└── e2e.cjs        (183 check)  Kiểm thử toàn trình trên Chrome/Edge thật qua CDP (gồm 0x09, rw & di động 390px)
docs/                           Bộ 7 tài liệu chuyên sâu từ từ điển thuật ngữ đến đọc hiểu từng hàm
```

---

## Bộ Tài liệu Đọc hiểu Chi tiết

Mọi tài liệu đều được viết theo lối giải thích rõ bản chất, có sơ đồ luồng dữ liệu và chú thích thuật ngữ:

| Tài liệu | Nội dung chính |
|---|---|
| [00 — Từ điển Thuật ngữ](docs/00-tu-dien-thuat-ngu.md) | Giải thích dễ hiểu toàn bộ thuật ngữ mật mã, HTTP/bảo mật, SQLite/S3/Docker và thuật toán kèm vị trí trong code |
| [01 — Kiến trúc Hệ thống](docs/01-kien-truc.md) | Mô hình "1 Key = 1 Ổ đĩa", 6 gói nhị phân + Framed Body, 9 bảng SQLite, 6 luồng hoạt động, GC Outbox & 4 cách triển khai |
| [02 — Thuật toán & Cấu trúc dữ liệu](docs/02-thuat-toan.md) | HKDF, STREAM AEAD (`0x04`), Drive (`0x05`), Share `ro`/`rw` (`0x06`), ECIES (`0x07`/`0x08`), Local Keyring (`0x09`), Framed Body, Diff, Fuzzy, Frecency, ZIP & SigV4 |
| [03 — Mô hình Bảo mật](docs/03-bao-mat.md) | Phân tích tấn công thực tế, XSS/CSP/Magic Bytes, cách ly quyền `#s=…`/`#d=…`, Production Hardening P0/P1 & HSTS |
| [04 — Đặc tả HTTP API](docs/04-api.md) | Cách đọc đặc tả API, bảng toàn bộ endpoint Kho/Chia sẻ (`ro`/`rw`)/Drop Box/Hệ thống (`/api/ready`), header `X-ZKV-*`, Rate Limit & mã lỗi |
| [05 — Hướng dẫn Đọc code](docs/05-doc-code.md) | Lộ trình đọc mã nguồn 5 chặng, vai trò từng mô-đun `src/*` và `public/*` cùng các kỹ thuật thiết kế quan trọng |
| [06 — Kiểm thử & Tự kiểm chứng](docs/06-kiem-thu.md) | Giải thích 74 Unit/Integration test + 183 kiểm tra E2E trên Chrome thật, CI GitHub Actions và hướng dẫn tự trải nghiệm |

---

## Chạy Kiểm thử Tự động (257 kiểm tra)

```bash
npm test                 # Chạy 74 Unit & Server Integration test trên 6 tệp test/*.test.js
npm run test:e2e         # Chạy 183 kiểm tra E2E điều khiển Chrome/Edge thật (cần có Chrome hoặc Edge trên máy)
```
