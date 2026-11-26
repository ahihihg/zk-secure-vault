# ZK-Vault Drive

**Một key duy nhất mở cả một kho lưu trữ mã hoá** (nhiều tệp lớn chia khối 4 MB + cây thư mục lồng nhau nhiều tầng giống Google Drive) — không tài khoản, không mật khẩu, và server hoàn toàn không biết tên tệp hay cấu trúc thư mục.

```
tạo cây thư mục / chọn nhiều tệp  ──►  chia khối 4 MB & mã hoá tại trình duyệt  ──►  nhận 1 key ZKV1-…
dán key ZKV1-…                    ──►  giải mã cây thư mục tức thì tại máy      ──►  mở / tải / tạo folder / đổi tên / chuyển / xoá
```

## Chạy thử

Mở Docker Desktop, sau đó chạy đúng **một lệnh duy nhất**:

```bash
node src/server.js
# Tự động bật MinIO (docker compose up -d) nếu chưa chạy,
# tạo bucket zk-vault và chạy ZK-Vault tại http://127.0.0.1:8787
# Tuỳ chọn: MAX_FILE_MB=2048 MAX_VAULT_MB=10240 node src/server.js
```

Không cần `npm install`. Server chỉ dùng module có sẵn trong Node 24 (`node:http`, `node:sqlite`, `node:crypto`, `node:child_process`) theo mô hình **Hybrid toàn thời gian**:
- **SQLite** (`data/vault.db`): chỉ lưu metadata quản lý vòng đời & phiên bản (`secrets`, `vault_meta`, `secret_chunks`).
- **MinIO S3** (bucket `zk-vault`): lưu 100% bản mã theo cấu trúc **phẳng hoàn toàn** (`<id>.zkv` cho bản đồ cây thư mục đã mã hoá và `<id>/<blobId>/<index>.part` cho từng khối 4 MB).

![Giao diện tạo kho và gửi dữ liệu](docs/screenshot-send.png)

![Dán key mở trình quản lý kho](docs/screenshot-open.png)

## Điều gì khiến nó "Zero-Knowledge Drive"

| Trình duyệt (Client) giữ | Server & MinIO S3 giữ |
|---|---|
| Key gốc `K` 32 byte (`ZKV1-…` đưa cho người dùng) | `id` = ảnh băm một chiều của `authKey` |
| `encKey` — khoá giải mã bản đồ cây thư mục, **không bao giờ rời máy** | `<id>.zkv` — bản đồ cây thư mục đã mã hoá (vài KB) |
| `fileKey` riêng 32 byte cho từng tệp trong kho | `<id>/<blobId>/<i>.part` — các khối nhị phân phẳng (≤ 4 MB) |
| Tên thư mục, cấu trúc cha-con, tên tệp, định dạng MIME | `manifest_version` (chống ghi đè) & thời điểm hết hạn |

Dump toàn bộ SQLite và MinIO cũng không thể biết trong kho có bao nhiêu thư mục, đặt tên là gì, hay khối `.part` nào thuộc thư mục nào.

## Cấu trúc mã nguồn

```
src/
├── crypto.js     # HKDF + AES-256-GCM: gói đơn (v1/v2), chia khối STREAM AEAD (v3/v4) & cây thư mục Drive (v5)
├── keycode.js    # Định dạng key ZKV1-… : Base64URL, 43 ký tự
├── s3.js         # Client MinIO S3 thuần Node.js (AWS Signature v4)
└── server.js     # HTTP API + SQLite (metadata & khoá phiên bản) + MinIO S3 + tự động dọn rác
public/
├── index.html    # Giao diện Tạo kho (Staging Drive) & Quản lý kho trực tiếp (Live Drive Explorer)
├── app.js        # Điều hướng cây thư mục, file.slice(4 MB), upload/download đa luồng, tìm kiếm tức thì
└── style.css
test/
├── keycode.test.js  # 11 test
├── crypto.test.js   # 26 test
├── server.test.js   # 24 test
└── e2e.cjs          # 30 kiểm tra tự động trên Chrome thật
docs/                # Bộ tài liệu đọc hiểu chi tiết từ kiến trúc đến từng hàm code
```

## Tài liệu đọc hiểu chi tiết

| File | Nội dung |
|---|---|
| [01-kiến trúc](docs/01-kien-truc.md) | Mô hình "1 Key = 1 Kho", tách cây thư mục logic và lưu trữ phẳng trên MinIO, khoá phiên bản & dọn rác |
| [02-thuật toán](docs/02-thuat-toan.md) | HKDF, AES-256-GCM, chia khối STREAM AEAD (`v4`) và cấu trúc cây thư mục `VERSION_DRIVE` (`v5`) |
| [03-bảo mật](docs/03-bao-mat.md) | Mô hình mối đe doạ: chống lộ cấu trúc thư mục, chống tráo khối/cắt cụt, chống chu trình & ghi đè |
| [04-API](docs/04-api.md) | Đặc tả toàn bộ endpoint, header `X-ZKV-Blob-Ids`, `X-ZKV-If-Version` và bảng mã lỗi |
| [05-đọc code](docs/05-doc-code.md) | Hướng dẫn đọc từng file, từng hàm quan trọng và mẹo không tràn RAM trình duyệt |
| [06-kiểm thử](docs/06-kiem-thu.md) | Giải thích 61 unit/server test + 30 kiểm tra E2E và cách tự kiểm chứng thực tế |

## Kiểm thử

```bash
node --test test/keycode.test.js test/crypto.test.js test/server.test.js
node test/e2e.cjs        # cần Chrome hoặc Edge
```

## Giới hạn đã biết

- **Mất key là mất toàn bộ kho.** Không có tài khoản nên không có cơ chế khôi phục hộ.
- **Ai cầm key là có toàn quyền trên kho** (xem, tải xuống, tạo/đổi tên/di chuyển/xoá tệp và thư mục).
- Mặc định mỗi tệp tối đa **2 GB** (`MAX_FILE_MB`), tổng cả kho tối đa **5 GB** (`MAX_VAULT_MB`), và tự động hết hạn sau **7 ngày** không chỉnh sửa.
