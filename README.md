# ZK-Vault Drive

**Ổ đĩa đám mây Zero-Knowledge bằng một key duy nhất** — quản lý cây thư mục lồng nhau nhiều tầng và lưu trữ tệp lớn (mỗi tệp ≤ **2 GB**, cả kho ≤ **5 GB**, tự chia khối `4 MB`) không cần tài khoản. Server và MinIO S3 hoàn toàn không biết tên tệp hay cấu trúc thư mục.

```
khởi tạo kho  ──►  sinh key ZKV1-… 256-bit  ──►  tạo folder / soạn .txt / tải tệp lớn (chia khối 4 MB)
dán key       ──►  giải mã cây thư mục tức thì tại máy  ──►  xem / sửa .txt / tải tệp / đổi tên / chuyển / xoá
```

## Chạy thử

Mở Docker Desktop, sau đó chạy đúng **một lệnh duy nhất**:

```bash
node src/server.js
# Tự động bật MinIO (docker compose up -d) nếu chưa chạy,
# tạo bucket zk-vault và chạy ZK-Vault Drive tại http://127.0.0.1:8787
# Tuỳ chọn nâng hạn mức: MAX_FILE_MB=4096 MAX_VAULT_MB=20480 node src/server.js
```

Không cần `npm install`. Server chỉ dùng module có sẵn trong Node 24 (`node:http`, `node:sqlite`, `node:crypto`, `node:child_process`) theo mô hình **Hybrid toàn thời gian**:
- **SQLite** (`data/vault.db`): chỉ lưu metadata vòng đời, khoá phiên bản & chỉ số khối (`secrets`, `vault_meta`, `secret_chunks`).
- **MinIO S3** (bucket `zk-vault`): lưu 100% bản mã theo cấu trúc **phẳng hoàn toàn** (`<id>.zkv` cho bản đồ cây thư mục `0x05` và `<id>/<blobId>/<index>.part` cho từng khối 4 MB `0x04`).

![Không gian làm việc của ZK-Vault Drive](docs/screenshot-send.png)

![Mở kho và tìm kiếm theo đường dẫn thư mục](docs/screenshot-open.png)

## Điều gì khiến nó là "Zero-Knowledge Drive"

| Trình duyệt (Client) giữ | Server & MinIO S3 giữ |
|---|---|
| Key gốc `K` 32 byte (`ZKV1-…` đưa cho người dùng) | `id` = ảnh băm một chiều của `authKey` |
| `encKey` — khoá giải mã bản đồ cây thư mục, **không bao giờ rời máy** | `<id>.zkv` — bản đồ cây thư mục đã mã hoá (vài KB) |
| `fileKey` 32 byte riêng biệt cho từng tệp trong kho | `<id>/<blobId>/<i>.part` — các khối nhị phân phẳng (≤ 4 MB) |
| Tên thư mục, quan hệ cha-con, tên tệp, kiểu MIME | `manifest_version` (chống ghi đè) & thời điểm hết hạn |

## Cấu trúc mã nguồn

```
src/
├── crypto.js     # HKDF-SHA256 + AES-256-GCM: Bản đồ Kho (0x05) & chia khối STREAM AEAD (0x04)
├── keycode.js    # Định dạng key ZKV1-… : Base64URL, 43 ký tự
├── s3.js         # Client MinIO S3 thuần Node.js (AWS Signature v4)
└── server.js     # HTTP API + 3 bảng SQLite + MinIO S3 + Optimistic Locking & dọn rác tự động
public/
├── index.html    # Giao diện Cloud Drive toàn khung + trình tạo/xem/sửa tệp văn bản (.txt)
├── app.js        # Điều hướng Breadcrumb, file.slice(4 MB), upload/download đa luồng, tìm kiếm tức thì
└── style.css
test/
├── keycode.test.js  # 11 test định dạng key
├── crypto.test.js   # 12 test dẫn xuất khoá, chia khối STREAM AEAD & cây thư mục
├── server.test.js   # 8 test tích hợp toàn diện API, xung đột 409, dọn rác & MinIO SigV4
└── e2e.cjs          # 19 kiểm tra tự động trên Chrome thật
docs/                # Bộ tài liệu đọc hiểu chi tiết từ kiến trúc đến từng hàm code
```

## Tài liệu đọc hiểu chi tiết

| File | Nội dung |
|---|---|
| [01-kiến trúc](docs/01-kien-truc.md) | Mô hình "1 Key = 1 Ổ đĩa", phân tách cây thư mục logic & lưu trữ phẳng trên MinIO |
| [02-thuật toán](docs/02-thuat-toan.md) | HKDF-SHA256, chia khối STREAM AEAD (`0x04`) và cấu trúc cây thư mục (`0x05`) |
| [03-bảo mật](docs/03-bao-mat.md) | Mô hình mối đe doạ: ẩn cấu trúc kho, chống tráo khối/cắt cụt, chống chu trình & ghi đè |
| [04-API](docs/04-api.md) | Đặc tả toàn bộ endpoint, header `X-ZKV-Blob-Ids`, `X-ZKV-If-Version` và bảng mã lỗi |
| [05-đọc code](docs/05-doc-code.md) | Bản đồ đọc mã nguồn chi tiết từng file và cơ chế quản lý RAM trình duyệt |
| [06-kiểm thử](docs/06-kiem-thu.md) | Giải thích 31 unit/server test + 19 kiểm tra E2E và cách tự kiểm chứng thực tế |

## Kiểm thử

```bash
node --test test/keycode.test.js test/crypto.test.js test/server.test.js
node test/e2e.cjs        # cần Chrome hoặc Edge
```
