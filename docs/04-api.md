# 04 — Đặc tả HTTP API

Base URL mặc định: `http://127.0.0.1:8787`

Mọi endpoint thao tác dữ liệu đều yêu cầu header xác thực:
```
Authorization: Bearer <authKey hoặc shareAuthKey Base64URL, 43 ký tự>
```

## Bảng tổng hợp các Endpoint

### 1. API Kho lưu trữ (xác thực bằng `vaultAuthKey`)

| Method | Đường dẫn | Header / Query bắt buộc | Body | Mô tả |
|---|---|---|---|---|
| `POST` | `/api/secret` | `X-ZKV-Blob-Ids` *(tuỳ chọn `X-ZKV-TTL`)* | Gói Drive Manifest (`0x05`) | Khởi tạo kho lưu trữ mới (`version = 1`) |
| `GET` | `/api/secret` | — | — | Tải `<id>.zkv` kèm `X-ZKV-Version` & `X-ZKV-Expires` |
| `PUT` | `/api/secret` | `X-ZKV-Blob-Ids`, `X-ZKV-If-Version` *(tuỳ chọn `X-ZKV-TTL`)* | Gói Drive Manifest (`0x05`) mới | Cập nhật cây thư mục, kiểm tra xung đột `409` & dọn blob cũ |
| `PATCH` | `/api/secret/expiry` | `X-ZKV-TTL` hoặc JSON `{ "ttlSeconds": <n> }` | *(tuỳ chọn JSON)* | Thay đổi thời gian tự huỷ của kho (`0` = Không tự huỷ) |
| `DELETE` | `/api/secret` | — | — | Xoá vĩnh viễn kho, toàn bộ khối `.part` và mọi liên kết chia sẻ |
| `PUT` | `/api/secret/chunk` | `?blobId=<32hex>&index=<n>` | Gói khối `.part` (`0x04`) | Tải lên một khối `≤ 4 MB` đã mã hoá |
| `GET` | `/api/secret/chunk` | `?blobId=<32hex>&index=<n>` | — | Tải xuống một khối `.part` |
| `GET` | `/api/secret/chunks` | `?blobId=<32hex>` | — | Liệt kê các chỉ số khối đã tải lên của `blobId` |

### 2. API Chia sẻ chỉ đọc (Read-Only Share Link) & Hệ thống

| Method | Đường dẫn | Xác thực | Header / Query | Body | Mô tả |
|---|---|---|---|---|---|
| `POST` | `/api/share` | `vaultAuthKey` | `X-ZKV-Share-Id`, `X-ZKV-Share-Kind` (`file` \| `folder`), `X-ZKV-Blob-Id` / `X-ZKV-Blob-Ids` *(tuỳ chọn `X-ZKV-TTL`, `X-ZKV-Share-Mode: ro`)* | Gói Share Manifest (`0x06`, ≤ 2 MB) | Tạo liên kết chia sẻ chỉ đọc cho 1 tệp hoặc 1 thư mục |
| `PUT` | `/api/share` | `vaultAuthKey` | `X-ZKV-Share-Id`, `X-ZKV-Share-Kind`, `X-ZKV-Blob-Ids` | Gói Share Manifest (`0x06`, ≤ 2 MB) | Đồng bộ nội dung mới của thư mục đang chia sẻ (tăng `version`, giữ nguyên link `#s=...`) |
| `GET` | `/api/shares` | `vaultAuthKey` | *(tuỳ chọn `?blobId=<32hex>&kind=file\|folder`)* | — | Liệt kê các liên kết chia sẻ còn hiệu lực của kho / của 1 tệp |
| `DELETE` | `/api/shares` | `vaultAuthKey` | — | — | Thu hồi toàn bộ liên kết chia sẻ đang hoạt động của kho |
| `DELETE` | `/api/share` | `vaultAuthKey` | `?shareId=<32hex>` | — | Thu hồi ngay 1 liên kết chia sẻ |
| `GET` | `/api/share` | `shareAuthKey` | — | — | Người nhận tải gói `shares/<shareId>.zks` (`0x06`) kèm `X-ZKV-Share-Kind` |
| `GET` | `/api/share/chunk` | `shareAuthKey` | `?index=<n>` *(thêm `&blobId=<32hex>` khi chia sẻ thư mục)* | — | Người nhận tải khối `.part` chỉ đọc trong phạm vi tệp/thư mục được chia sẻ |

### 3. API Hòm nhận tệp Zero-Knowledge (`#d=...`)

| Method | Đường dẫn | Xác thực | Header / Query | Body | Mô tả |
|---|---|---|---|---|---|
| `POST` | `/api/drop` | `vaultAuthKey` | `X-ZKV-Drop-Id` *(tuỳ chọn `X-ZKV-TTL`, `X-ZKV-Drop-Max-Items`, `X-ZKV-Drop-Max-File-Bytes`)* | Gói Drop Info (`0x08`, ≤ 64 KB) | Tạo Hòm nhận tệp chỉ gửi lên |
| `GET` | `/api/drops` | `vaultAuthKey` | — | — | Liệt kê Hòm nhận tệp đang hoạt động & số tệp chờ duyệt |
| `DELETE` | `/api/drop` | `vaultAuthKey` | `?dropId=<32hex>` | — | Thu hồi Hòm nhận tệp và xoá mọi tệp còn chờ duyệt |
| `GET` | `/api/drop/items` | `vaultAuthKey` | *(tuỳ chọn `?dropId=<32hex>`)* | — | Tải danh sách phong bì `0x07` (`envelopeB64`) đang chờ chủ kho duyệt |
| `DELETE` | `/api/drop/item` | `vaultAuthKey` | `?itemId=<32hex>` *(thêm `&keepBlob=1` khi đã nhập vào kho)* | — | Xác nhận đã nhập (`keepBlob=1`) hoặc từ chối xoá sạch khối (`keepBlob` vắng mặt) |
| `GET` | `/api/drop` | `dropAuthKey` | — | — | Người gửi tải gói `drops/<dropId>.zkd` (`0x08`) kèm hạn mức & số lượt còn lại |
| `PUT` | `/api/drop/chunk` | `dropAuthKey` | `?blobId=<32hex>&index=<n>` | Gói khối `.part` (`0x04`) | Người gửi tải khối `≤ 4 MB` (chặn ghi đè `blobId` bằng `409 BLOB_CONFLICT`) |
| `POST` | `/api/drop/submit` | `dropAuthKey` | `X-ZKV-Blob-Id` | Phong bì ECIES (`0x07`, ≤ 64 KB) | Chốt nộp phong bì `0x07` sau khi đủ các khối liên tục `0..N-1` |
| `GET` | `/api/health` | — | — | — | Trạng thái hệ thống & cấu hình `maxFileBytes`, `maxVaultBytes` |

---

## Chi tiết các Endpoint chính

### 1. `POST /api/secret` — Khởi tạo Kho mới
- **Headers:** `Authorization: Bearer <authKey>`, `Content-Type: application/octet-stream`, `X-ZKV-Blob-Ids: <blob1,blob2,...>` *(truyền `none` nếu khởi tạo kho trống)*, tuỳ chọn `X-ZKV-TTL: <số giây>` (`0` = không tự huỷ, mặc định `0`; khi bật từ `60` đến `315360000` giây).
- **Body:** Gói nhị phân Drive Manifest có byte đầu `0x05` (tối thiểu 29 byte, tối đa 10 MB).
- **Response `201`:**
  ```json
  {
    "ok": true,
    "id": "110ceb4b4b5810c5fe78756e32c6f7a5",
    "version": 1,
    "size": 9437512,
    "manifestSize": 328,
    "chunkBytes": 9437184,
    "fileCount": 1,
    "expiresAt": 0,
    "storage": "minio-s3"
  }
  ```

### 2. `GET /api/secret` — Mở Bản đồ Kho
- Trả về `200 OK` (`application/octet-stream`) chứa bytes của `<id>.zkv`.
- **Response Headers:**
  - `X-ZKV-Version`: số nguyên phiên bản hiện tại của bản đồ kho.
  - `X-ZKV-Expires`: mốc thời gian hết hạn (mili-giây Unix; `0` nếu kho không tự huỷ).

### 3. `PUT /api/secret` — Cập nhật Cây thư mục & Đồng bộ Khối
- **Headers:** `Authorization: Bearer <authKey>`, `X-ZKV-Blob-Ids: <danh sách blobId còn trong kho — gồm cả phiên bản lịch sử versions[] — hoặc "none">`, `X-ZKV-If-Version: <version client đang giữ>`.
- **Xử lý trên Server:**
  1. Nếu `X-ZKV-If-Version` khác `manifest_version` hiện tại → trả **`409 VERSION_CONFLICT`**.
  2. Kiểm tra mọi `blobId` trong `X-ZKV-Blob-Ids` đều đã tải lên đủ và liên tục các khối `0..N-1` (`400 INCOMPLETE_CHUNKS` nếu thiếu).
  3. Lưu `<id>.zkv` mới (bao gồm cả `nodes`, `versions[]`, `folderShares[]` và `recentAccess[]` đã mã hoá kín), tăng `manifest_version + 1`, gia hạn TTL và **xoá sạch khỏi SQLite + S3 mọi khối `.part` của các `blobId` không còn nằm trong `X-ZKV-Blob-Ids`** (tệp bị xoá hoặc phiên bản lịch sử bị gỡ) cùng mọi liên kết chia sẻ trỏ vào các `blobId` đó.

> **Tài nguyên tĩnh dùng chung (`SOURCE_ASSETS`):** Ngoài thư mục `public/`, server phục vụ trực tiếp các mô-đun chia sẻ giữa Client & Node (`/crypto.js`, `/keycode.js`, `/zip.js`, `/diff.js`, `/search.js`) dưới chính sách `Content-Security-Policy` chặt chẽ (`script-src 'self'`).

### 4. `PATCH /api/secret/expiry` — Cấu hình thời gian tự huỷ
- Cho phép đổi giữa `Không tự huỷ` (`ttlSeconds = 0`) và hẹn giờ tự huỷ (`60 .. 315360000` giây) mà không cần tải lại Manifest.

### 5. `PUT / GET /api/secret/chunk` — Lưu & Tải Khối 4 MB
- Lưu trên S3 tại `<id>/<blobId>/<index>.part`.
- Chặn khối đơn `> 8 MB`, tổng một tệp `> 2 GB` (`MAX_FILE_MB`) và tổng toàn kho `> 5 GB` (`MAX_VAULT_MB`).

### 6. Luồng Chia sẻ Chỉ đọc & Đồng bộ thư mục (`/api/share*`)
- Chủ kho dùng `vaultAuthKey` gọi `POST /api/share` với `X-ZKV-Share-Id` (32 hex tính từ `shareAuthKey`), `X-ZKV-Share-Kind: file | folder`, `X-ZKV-Blob-Id` (cho tệp) hoặc `X-ZKV-Blob-Ids` (`none` nếu thư mục trống) và body là gói `0x06` đã mã hoá. Tối đa `200` liên kết chia sẻ/kho.
- Khi thư mục đang chia sẻ có thay đổi, trình duyệt chủ kho dùng lại `shareKey` lưu kín trong `<id>.zkv` (`0x05`) để mã hoá gói `0x06` mới và gọi `PUT /api/share` — giữ nguyên link `#s=...` cũ.
- Người nhận tách `shareKey` từ `#s=...`, dẫn xuất `shareAuthKey` rồi gọi `GET /api/share` (nhận gói `0x06` + header `X-ZKV-Share-Kind`, `X-ZKV-Share-Mode: ro`, `X-ZKV-Share-Version`, `X-ZKV-Share-Expires`) và `GET /api/share/chunk?index=<n>` (kèm `&blobId=<32hex>` nếu là thư mục) để giải mã từng khối.

---

## Bảng Mã lỗi

| HTTP | `error` | Khi nào xảy ra |
|---|---|---|
| `400` | `BAD_CONTAINER` | Gói `/api/secret` hoặc `/api/share` ngắn hơn 29 byte |
| `400` | `BAD_VERSION` | Byte đầu của gói `/api/secret` khác `0x05` hoặc `/api/share` khác `0x06` |
| `400` | `BAD_BLOB_ID` | Thiếu header `X-ZKV-Blob-Ids` / `X-ZKV-Blob-Id` hoặc sai định dạng 32 hex |
| `400` | `BAD_SHARE_ID` / `BAD_SHARE_MODE` | `shareId` không đúng 32 hex hoặc chế độ khác `ro` |
| `400` | `BAD_TTL` | Giá trị `X-ZKV-TTL` / `ttlSeconds` không hợp lệ |
| `400` | `BAD_CHUNK_INDEX` | Tham số `index` không hợp lệ (`0..9999`) |
| `400` | `BAD_CHUNK` | Gói `.part` ngắn hơn 17 byte hoặc byte đầu khác `0x04` |
| `400` | `INCOMPLETE_CHUNKS` | Chốt Manifest khi có tệp chưa tải lên đủ liên tục các khối `0..N-1` |
| `400` | `TOO_MANY_FILES` / `TOO_MANY_SHARES` / `TOO_MANY_DROPS` | Kho vượt quá 2.000 tệp, 200 liên kết chia sẻ hoặc 100 hòm nhận tệp |
| `401` | `UNAUTHORIZED` | Thiếu hoặc sai `Authorization: Bearer <authKey / shareAuthKey / dropAuthKey>` |
| `403` | `DROP_FULL` | Hòm nhận tệp đã đạt số lượng tệp chờ duyệt tối đa |
| `404` | `NOT_FOUND` / `EXPIRED` | Không tìm thấy kho/khối/liên kết chia sẻ/hòm nhận hoặc đã hết hạn / đã thu hồi |
| `409` | `VERSION_CONFLICT` / `BLOB_CONFLICT` | Xung đột phiên bản kho hoặc ghi đè `blobId` đã tồn tại từ hòm nhận |
| `413` | `PAYLOAD_TOO_LARGE` | Vượt hạn mức khối (8 MB), gói chia sẻ (64 KB), tệp (2 GB) hoặc cả kho (5 GB) |
| `429` | `RATE_LIMITED` | Gửi quá giới hạn tần suất theo IP |
