# 04 — Đặc tả HTTP API

Base URL mặc định: `http://127.0.0.1:8787`

Mọi endpoint thao tác dữ liệu đều yêu cầu header xác thực:
```
Authorization: Bearer <authKey Base64URL, 43 ký tự>
```

## Bảng tổng hợp các Endpoint

| Method | Đường dẫn | Header / Query bắt buộc | Body | Mô tả |
|---|---|---|---|---|
| `POST` | `/api/secret` | `X-ZKV-Blob-Ids` | Gói Drive Manifest (`0x05`) | Khởi tạo kho lưu trữ mới (`version = 1`) |
| `GET` | `/api/secret` | — | — | Tải gói Drive Manifest `<id>.zkv` kèm `X-ZKV-Version` |
| `PUT` | `/api/secret` | `X-ZKV-Blob-Ids`, `X-ZKV-If-Version` | Gói Drive Manifest (`0x05`) mới | Cập nhật cây thư mục, kiểm tra xung đột & dọn blob cũ |
| `DELETE` | `/api/secret` | — | — | Xoá vĩnh viễn toàn bộ kho khỏi MinIO & SQLite |
| `PUT` | `/api/secret/chunk` | `?blobId=<32hex>&index=<n>` | Gói khối `.part` (`0x04`) | Tải lên một khối `≤ 4 MB` đã mã hoá |
| `GET` | `/api/secret/chunk` | `?blobId=<32hex>&index=<n>` | — | Tải xuống một khối `.part` |
| `GET` | `/api/secret/chunks` | `?blobId=<32hex>` | — | Liệt kê các chỉ số khối đã tải lên của `blobId` |
| `GET` | `/api/health` | — | — | Trạng thái hệ thống & cấu hình `maxFileBytes`, `maxVaultBytes` |

---

## Chi tiết các Endpoint chính

### 1. `POST /api/secret` — Khởi tạo Kho mới
- **Headers:** `Authorization: Bearer <authKey>`, `Content-Type: application/octet-stream`, `X-ZKV-Blob-Ids: <blob1,blob2,...>` *(truyền `none` nếu khởi tạo kho trống hoặc kho mới chỉ có thư mục rỗng)*.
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
    "expiresAt": 1763513021000,
    "storage": "minio-s3"
  }
  ```

### 2. `GET /api/secret` — Mở Bản đồ Kho
- Trả về `200 OK` (`application/octet-stream`) chứa bytes của `<id>.zkv`.
- **Response Headers:**
  - `X-ZKV-Version`: số nguyên phiên bản hiện tại của bản đồ kho.
  - `X-ZKV-Expires`: mốc thời gian hết hạn (mili-giây Unix).

### 3. `PUT /api/secret` — Cập nhật Cây thư mục & Đồng bộ Khối
- **Headers:** `Authorization: Bearer <authKey>`, `X-ZKV-Blob-Ids: <danh sách blobId còn trong kho hoặc "none">`, `X-ZKV-If-Version: <version client đang giữ>`.
- **Xử lý trên Server:**
  1. Nếu `X-ZKV-If-Version` khác `manifest_version` hiện tại → trả **`409 VERSION_CONFLICT`**.
  2. Kiểm tra mọi `blobId` trong `X-ZKV-Blob-Ids` đều đã tải lên đủ và liên tục các khối `0..N-1` (`400 INCOMPLETE_CHUNKS` nếu thiếu).
  3. Lưu `<id>.zkv` mới, tăng `manifest_version + 1`, làm mới TTL thêm 7 ngày, và **xoá sạch khỏi SQLite + MinIO mọi khối `.part` của các `blobId` không còn nằm trong `X-ZKV-Blob-Ids`**.

### 4. `PUT / GET /api/secret/chunk` — Lưu & Tải Khối 4 MB
- Lưu trên MinIO tại `<id>/<blobId>/<index>.part`.
- Chặn khối đơn `> 8 MB`, tổng một tệp `> 2 GB` (`MAX_FILE_MB`) và tổng toàn kho `> 5 GB` (`MAX_VAULT_MB`).

---

## Bảng Mã lỗi

| HTTP | `error` | Khi nào xảy ra |
|---|---|---|
| `400` | `BAD_CONTAINER` | Gói `/api/secret` ngắn hơn 29 byte |
| `400` | `BAD_VERSION` | Byte đầu của gói `/api/secret` khác `0x05` |
| `400` | `BAD_BLOB_ID` | Thiếu header `X-ZKV-Blob-Ids` hoặc `blobId` không đúng 32 ký tự hex |
| `400` | `BAD_CHUNK_INDEX` | Tham số `index` không hợp lệ (`0..9999`) |
| `400` | `BAD_CHUNK` | Gói `.part` ngắn hơn 17 byte hoặc byte đầu khác `0x04` |
| `400` | `INCOMPLETE_CHUNKS` | Chốt Manifest khi có tệp chưa tải lên đủ liên tục các khối `0..N-1` |
| `400` | `TOO_MANY_FILES` | Kho vượt quá 2.000 tệp |
| `401` | `UNAUTHORIZED` | Thiếu hoặc sai `Authorization: Bearer <authKey>` |
| `404` | `NOT_FOUND` / `EXPIRED` | Không tìm thấy kho/khối hoặc kho đã hết hạn 7 ngày |
| `409` | `VERSION_CONFLICT` | Xung đột phiên bản khi 2 tab/máy cùng sửa kho |
| `413` | `PAYLOAD_TOO_LARGE` | Vượt hạn mức khối (8 MB), tệp (2 GB) hoặc cả kho (5 GB) |
| `429` | `RATE_LIMITED` | Gửi quá giới hạn tần suất theo IP |
