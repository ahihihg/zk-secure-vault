# ZK-Vault Drive

**Ổ đĩa đám mây Zero-Knowledge bằng một key duy nhất** — giao diện **Block/Card kiểu Google Drive** (chuyển đổi Lưới/Danh sách), quản lý cây thư mục lồng nhau nhiều tầng, lưu trữ tệp lớn (mỗi tệp ≤ **2 GB**, cả kho ≤ **5 GB**, chia khối `4 MB`), **lịch sử phiên bản tệp** (tối đa 10 bản cũ/tệp kèm **so sánh khác biệt LCS/Myers Diff**), **tìm kiếm mờ tiếng Việt + Damerau–Levenshtein**, **đề xuất Mở gần đây (Frecency)** đồng bộ kín trong kho, **chọn nhiều mục** tải `.zip` / di chuyển / xoá mềm hàng loạt, **Thùng rác** giữ bản phục hồi 30 ngày, **Trung tâm quản lý liên kết chia sẻ**, **Hòm nhận tệp một chiều (`#d=...`)** bằng ECIES P-256, xem trước an toàn ảnh/PDF, chia sẻ liên kết **chỉ đọc (`#s=...`)** cho từng tệp hoặc **cả thư mục tự động đồng bộ** (`PUT /api/share`), **tải cả thư mục thành `.zip` truyền luồng** qua `showSaveFilePicker` (kèm fallback Blob đa trình duyệt) — không cần tài khoản, **0 byte `localStorage`**. Server và S3 hoàn toàn không biết tên tệp hay cấu trúc thư mục.

```
khởi tạo kho  ──►  sinh key ZKV1-… 256-bit  ──►  tạo folder / soạn .txt / tải tệp lớn (chia khối 4 MB)
dán key       ──►  giải mã cây thư mục tại máy  ──►  xem trước ảnh & PDF / sửa .txt / chia sẻ #s=… / tải thẳng ra đĩa
```

## Chạy thử

Không cần `npm install`. Server chỉ dùng module có sẵn trong Node 24 (`node:http`, `node:sqlite`, `node:crypto`, `node:child_process`) theo mô hình **Hybrid toàn thời gian**:
- **SQLite** (`data/vault.db`): chỉ lưu metadata vòng đời, khoá phiên bản, chỉ số khối, chia sẻ & hòm nhận tệp (`secrets`, `vault_meta`, `secret_chunks`, `shares`, `share_blobs`, `drops`, `drop_items`, `drop_blobs`).
- **S3 / MinIO** (bucket `zk-vault`): lưu 100% bản mã theo cấu trúc **phẳng hoàn toàn** (`<id>.zkv` bản đồ kho `0x05`, `<id>/<blobId>/<index>.part` khối 4 MB `0x04`, `shares/<shareId>.zks` gói chia sẻ `0x06`, và `drops/<dropId>.*` gói `0x08`/`0x07`).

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
| `encKey` — khoá giải mã bản đồ cây thư mục, **không bao giờ rời máy** | `<id>.zkv` — bản đồ cây thư mục, `versions[]`, `recentAccess[]`, `fileShares[]`, `folderDrops[]` & `trash[]` đã mã hoá `0x05` |
| `fileKey` 32 byte riêng biệt cho từng tệp & từng phiên bản cũ | `<id>/<blobId>/<i>.part` — các khối nhị phân phẳng `0x04` (≤ 4 MB) |
| `shareKey` nằm trong `#s=…` & `dropToken` / `privKey` ECDH P-256 | `shares/<shareId>.zks` (`0x06`) & `drops/<dropId>.*` (`0x08`/`0x07`) |
| Tên thư mục, tên tệp, `versions[]`, `recentAccess[]`, tìm kiếm mờ & Diff | `manifest_version` (chống ghi đè `409`) & thời điểm tự huỷ (mặc định không tự huỷ) |

## Cấu trúc mã nguồn

```
src/
├── crypto.js     # HKDF + STREAM AEAD (0x04) + Drive (0x05, versions, recentAccess, trash) + Share (0x06) + Drop (0x07/0x08)
├── keycode.js    # Định dạng key ZKV1-… : Base64URL, 43 ký tự
├── zip.js        # Đóng gói ZIP truyền luồng (Streaming ZIP STORE + CRC-32 + ZIP64, UTF-8) & Multi-Select
├── diff.js       # Thuật toán so sánh văn bản LCS DP + Myers O((N+M)D) + Inline Token Diff
├── search.js     # Tìm kiếm mờ tiếng Việt (NFD + Damerau-Levenshtein + Fuzzy) & Frecency Ranking
├── s3.js         # Client MinIO / Cloudflare R2 / S3 thuần Node.js (AWS Signature v4 + Request Timeout)
└── server.js     # HTTP API + 8 bảng SQLite + S3 + Optimistic Locking 409, TTL, Share, Drop Box & Hardening
public/
├── index.html    # Giao diện Block/Card Drive, Lịch sử/Diff, Thùng rác, Share Dashboard (#s=…) & Hòm nhận (#d=…)
├── app.js        # Lưới/Danh sách, Tìm mờ, Mở gần đây 0x05, Chọn nhiều, Thùng rác, Drop Box, showSaveFilePicker & Blob fallback
└── style.css
test/
├── keycode.test.js  # 11 test định dạng key
├── crypto.test.js   # 22 test HKDF, STREAM AEAD, Drive (0x05, versions, recentAccess, trash, fileShares), Share (0x06) & Drop (0x07/0x08)
├── zip.test.js      # 4 test đóng gói ZIP truyền luồng, CRC-32 IEEE, trích xuất cây thư mục & multi-select
├── diff.test.js     # 4 test LCS DP, Myers O((N+M)D), Inline Token Diff & tiếng Việt
├── search.test.js   # 4 test chuẩn hoá tiếng Việt, Damerau-Levenshtein, Fuzzy & Frecency Ranking
├── server.test.js   # 16 test tích hợp API, 409, TTL, versioning GC, Share + DELETE /api/shares, Drop Box, Thùng rác, hardening & S3/R2
└── e2e.cjs          # 128 kiểm tra tự động trên Chrome thật (Block UI, Search, Recent, Versioning/Diff, Preview, Share Dashboard, Drop Box, Multi-Select, Trash & .zip)
docs/                # Bộ tài liệu đọc hiểu chi tiết từ kiến trúc đến từng hàm code
```

## Tài liệu đọc hiểu chi tiết

| File | Nội dung |
|---|---|
| [01-kiến trúc](docs/01-kien-truc.md) | Mô hình "1 Key = 1 Ổ đĩa", lưu trữ phẳng S3, chia sẻ chỉ đọc, hòm nhận `#d=…` & triển khai không cần Docker |
| [02-thuật toán](docs/02-thuat-toan.md) | HKDF, STREAM AEAD (`0x04`), Drive/Share (`0x05`/`0x06`), ECIES Drop Box (`0x07`/`0x08`), LCS Diff & Tìm mờ |
| [03-bảo mật](docs/03-bao-mat.md) | Mô hình mối đe doạ: ẩn cấu trúc kho, chống tráo khối/cắt cụt, preview an toàn, cách ly `#s=…`/`#d=…` & hardening |
| [04-API](docs/04-api.md) | Đặc tả toàn bộ endpoint Kho, Chia sẻ & Hòm nhận tệp (`/api/drop*`), header `X-ZKV-*` và bảng mã lỗi |
| [05-đọc code](docs/05-doc-code.md) | Bản đồ đọc mã nguồn chi tiết từng file và cơ chế stream thẳng ra đĩa `showSaveFilePicker` |
| [06-kiểm thử](docs/06-kiem-thu.md) | Giải thích 61 unit/server test + 128 kiểm tra E2E và cách tự kiểm chứng thực tế |

## Kiểm thử

```bash
npm test                 # hoặc: node --test test/keycode.test.js test/crypto.test.js test/zip.test.js test/diff.test.js test/search.test.js test/server.test.js
npm run test:e2e         # hoặc: node test/e2e.cjs (cần Chrome hoặc Edge)
```
