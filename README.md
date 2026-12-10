# ZK-Vault Drive

**Ổ đĩa đám mây Zero-Knowledge bằng một key duy nhất** — giao diện **Block/Card kiểu Google Drive** (chuyển đổi Lưới/Danh sách), quản lý cây thư mục lồng nhau nhiều tầng, lưu trữ tệp lớn (mỗi tệp ≤ **2 GB**, cả kho ≤ **5 GB**, chia khối `4 MB`), **lịch sử phiên bản tệp** (tối đa 10 bản cũ/tệp kèm **so sánh khác biệt LCS/Myers Diff**), **tìm kiếm mờ tiếng Việt + Damerau–Levenshtein**, **đề xuất Mở gần đây (Frecency)** đồng bộ kín trong kho, xem trước an toàn ảnh/PDF, chia sẻ liên kết **chỉ đọc (Read-Only `#s=...`)** cho từng tệp hoặc **cả thư mục có tự động đồng bộ** (`PUT /api/share`), **tải cả thư mục thành `.zip` truyền luồng** và tải thẳng từng khối ra đĩa qua `showSaveFilePicker` — không cần tài khoản, **0 byte `localStorage`**. Server và S3 hoàn toàn không biết tên tệp hay cấu trúc thư mục.

```
khởi tạo kho  ──►  sinh key ZKV1-… 256-bit  ──►  tạo folder / soạn .txt / tải tệp lớn (chia khối 4 MB)
dán key       ──►  giải mã cây thư mục tại máy  ──►  xem trước ảnh & PDF / sửa .txt / chia sẻ #s=… / tải thẳng ra đĩa
```

## Chạy thử

Không cần `npm install`. Server chỉ dùng module có sẵn trong Node 24 (`node:http`, `node:sqlite`, `node:crypto`, `node:child_process`) theo mô hình **Hybrid toàn thời gian**:
- **SQLite** (`data/vault.db`): chỉ lưu metadata vòng đời, khoá phiên bản, chỉ số khối & chia sẻ (`secrets`, `vault_meta`, `secret_chunks`, `shares`, `share_blobs`).
- **S3 / MinIO** (bucket `zk-vault`): lưu 100% bản mã theo cấu trúc **phẳng hoàn toàn** (`<id>.zkv` bản đồ kho `0x05`, `<id>/<blobId>/<index>.part` khối 4 MB `0x04`, và `shares/<shareId>.zks` gói chia sẻ `0x06`).

### Cách 1: Dùng Docker Desktop (1 lệnh duy nhất)

Mở Docker Desktop, sau đó chạy:

```bash
node src/server.js
# Tự động bật MinIO (docker compose up -d) nếu chưa chạy,
# tạo bucket zk-vault và chạy ZK-Vault Drive tại http://127.0.0.1:8787
# Tuỳ chọn nâng hạn mức: MAX_FILE_MB=4096 MAX_VAULT_MB=20480 node src/server.js
```

### Cách 2: Không cần Docker Desktop — dùng `minio.exe` (Windows, siêu nhẹ RAM)

Phù hợp cho máy ít RAM không muốn bật Docker Desktop:

1. Tải bản thực thi đơn lẻ `minio.exe` từ trang chính thức: `https://dl.min.io/server/minio/release/windows-amd64/minio.exe` (đặt vào một thư mục tuỳ ý, ví dụ `C:\minio\minio.exe`).
2. Mở một cửa sổ PowerShell chạy MinIO cục bộ (dùng đúng cổng và tài khoản mặc định của dự án):
   ```powershell
   $env:MINIO_ROOT_USER="minioadmin"
   $env:MINIO_ROOT_PASSWORD="minioadmin"
   C:\minio\minio.exe server .\data\minio --console-address ":9001"
   ```
3. Mở cửa sổ PowerShell thứ hai tại thư mục dự án và chạy server (tắt tự gọi Docker bằng `AUTO_START_MINIO=0`):
   ```powershell
   $env:AUTO_START_MINIO="0"
   node src/server.js
   ```
   Server sẽ tự phát hiện MinIO tại `http://127.0.0.1:9000`, tự tạo bucket `zk-vault` và khởi động ngay mà không cần Docker.

### Cách 3: Không cần Docker Desktop — dùng Cloudflare R2 (Cloud S3, miễn phí 10 GB/tháng)

`src/s3.js` ký chuẩn **AWS Signature Version 4 (`AWS4-HMAC-SHA256`)** nên kết nối trực tiếp được với **Cloudflare R2** (hoặc bất kỳ dịch vụ S3-compatible nào):

1. Trên Cloudflare Dashboard → **R2 Object Storage**:
   - Tạo bucket (ví dụ `zk-vault`).
   - Vào **Manage R2 API Tokens** → tạo token có quyền **Object Read & Write** trên bucket vừa tạo để lấy `Access Key ID`, `Secret Access Key` và **Account ID**.
2. Chạy server với các biến môi trường S3:
   ```powershell
   $env:AUTO_START_MINIO="0"
   $env:S3_ENDPOINT="https://<ACCOUNT_ID>.r2.cloudflarestorage.com"
   $env:S3_BUCKET="zk-vault"
   $env:S3_REGION="auto"
   $env:S3_ACCESS_KEY="<R2_ACCESS_KEY_ID>"
   $env:S3_SECRET_KEY="<R2_SECRET_ACCESS_KEY>"
   node src/server.js
   ```

> **Lưu ý khi dùng `showSaveFilePicker`:** Tính năng tải tệp ghi thẳng từng khối ra đĩa dùng File System Access API, hoạt động trên **Chrome / Edge** tại `http://127.0.0.1`, `http://localhost` hoặc `https://...` (khi triển khai lên domain thật bắt buộc dùng HTTPS).

![Không gian làm việc của ZK-Vault Drive](docs/screenshot-send.png)

![Mở kho và tìm kiếm theo đường dẫn thư mục](docs/screenshot-open.png)

## Điều gì khiến nó là "Zero-Knowledge Drive"

| Trình duyệt (Client) giữ | Server & S3 giữ |
|---|---|
| Key gốc `K` 32 byte (`ZKV1-…` đưa cho người dùng) | `id` = ảnh băm một chiều của `authKey` |
| `encKey` — khoá giải mã bản đồ cây thư mục, **không bao giờ rời máy** | `<id>.zkv` — bản đồ cây thư mục, lịch sử phiên bản & `recentAccess` đã mã hoá `0x05` (vài KB) |
| `fileKey` 32 byte riêng biệt cho từng tệp & từng phiên bản cũ | `<id>/<blobId>/<i>.part` — các khối nhị phân phẳng `0x04` (≤ 4 MB) |
| `shareKey` nằm trong URL fragment `#s=...` (không gửi lên server) | `shares/<shareId>.zks` — gói chia sẻ chỉ đọc `0x06` đã mã hoá |
| Tên thư mục, tên tệp, `versions[]`, `recentAccess[]`, tìm kiếm mờ & Diff | `manifest_version` (chống ghi đè `409`) & thời điểm tự huỷ (mặc định không tự huỷ) |

## Cấu trúc mã nguồn

```
src/
├── crypto.js     # HKDF-SHA256 + AES-256-GCM: Drive (0x05, versions, recentAccess), STREAM AEAD (0x04) & Share (0x06)
├── keycode.js    # Định dạng key ZKV1-… : Base64URL, 43 ký tự
├── zip.js        # Đóng gói ZIP truyền luồng (Streaming ZIP STORE + CRC-32 + ZIP64, UTF-8)
├── diff.js       # Thuật toán so sánh văn bản LCS DP + Myers O((N+M)D) + Inline Token Diff
├── search.js     # Tìm kiếm mờ tiếng Việt (NFD + Damerau-Levenshtein + Fuzzy) & Frecency Ranking
├── s3.js         # Client MinIO / Cloudflare R2 / S3 thuần Node.js (AWS Signature v4)
└── server.js     # HTTP API + 5 bảng SQLite + S3 + Optimistic Locking, TTL tuỳ chỉnh & Share File/Folder
public/
├── index.html    # Giao diện Block/Card Drive, lịch sử phiên bản, LCS Diff, preview & chia sẻ #s=…
├── app.js        # Lưới/Danh sách, tìm kiếm mờ, Mở gần đây đồng bộ 0x05, showSaveFilePicker & .zip
└── style.css
test/
├── keycode.test.js  # 11 test định dạng key
├── crypto.test.js   # 19 test dẫn xuất khoá, STREAM AEAD, Drive (0x05, versions, recentAccess) & Share (0x06)
├── zip.test.js      # 3 test đóng gói ZIP truyền luồng, CRC-32 IEEE & trích xuất cây thư mục
├── diff.test.js     # 4 test LCS DP, Myers O((N+M)D), Inline Token Diff & tiếng Việt
├── search.test.js   # 4 test chuẩn hoá tiếng Việt, Damerau-Levenshtein, Fuzzy & Frecency Ranking
├── server.test.js   # 13 test tích hợp API, 409, TTL, versioning GC, Share File/Folder + PUT /api/share & S3
└── e2e.cjs          # 86 kiểm tra tự động trên Chrome thật (Block UI, Search, Recent, Versioning/Diff, Preview, Share & .zip)
docs/                # Bộ tài liệu đọc hiểu chi tiết từ kiến trúc đến từng hàm code
```

## Tài liệu đọc hiểu chi tiết

| File | Nội dung |
|---|---|
| [01-kiến trúc](docs/01-kien-truc.md) | Mô hình "1 Key = 1 Ổ đĩa", lưu trữ phẳng trên S3, chia sẻ chỉ đọc & triển khai không cần Docker |
| [02-thuật toán](docs/02-thuat-toan.md) | HKDF-SHA256, STREAM AEAD (`0x04`), Drive/Share (`0x05`/`0x06`), LCS/Myers Diff, Tìm kiếm mờ & Frecency |
| [03-bảo mật](docs/03-bao-mat.md) | Mô hình mối đe doạ: ẩn cấu trúc kho, chống tráo khối/cắt cụt, preview an toàn & cách ly Read-Only |
| [04-API](docs/04-api.md) | Đặc tả toàn bộ endpoint Kho & Chia sẻ, header `X-ZKV-*` và bảng mã lỗi |
| [05-đọc code](docs/05-doc-code.md) | Bản đồ đọc mã nguồn chi tiết từng file và cơ chế stream thẳng ra đĩa `showSaveFilePicker` |
| [06-kiểm thử](docs/06-kiem-thu.md) | Giải thích 54 unit/server test + 86 kiểm tra E2E và cách tự kiểm chứng thực tế |

## Kiểm thử

```bash
node --test test/keycode.test.js test/crypto.test.js test/zip.test.js test/diff.test.js test/search.test.js test/server.test.js
node test/e2e.cjs        # cần Chrome hoặc Edge
```
