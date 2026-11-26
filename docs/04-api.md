# 04 — Đặc tả HTTP API

Base URL mặc định: `http://127.0.0.1:8787`

Mọi request thao tác dữ liệu đều xác thực bằng `authKey` dẫn xuất từ key người dùng:

```
Authorization: Bearer <authKey Base64URL, 43 ký tự>
```

## Tổng quan các Endpoint

| Method | Đường dẫn | Header / Query chính | Body | Mô tả |
|---|---|---|---|---|
| `POST` | `/api/secret` | `X-ZKV-Blob-Ids` (gói v5) hoặc `X-ZKV-Blob-Id` (gói v3) | Gói `v1`/`v2`/`v3`/`v5` | Tạo kho mới / lưu bản mã gốc (`version = 1`) |
| `GET` | `/api/secret` | — | — | Tải gói chính / Drive Manifest kèm header `X-ZKV-Version` |
| `PUT` | `/api/secret` | `X-ZKV-Blob-Ids`, `X-ZKV-If-Version` | Gói cập nhật mới | Cập nhật cây thư mục / ghi chú, kiểm tra xung đột & dọn blob cũ |
| `DELETE` | `/api/secret` | — | — | Xoá toàn bộ kho và mọi khối `.part` trên MinIO + SQLite |
| `PUT` | `/api/secret/chunk` | `?blobId=<32hex>&index=<n>` | Gói khối `.part` (`0x04`) | Tải lên một khối 4 MB đã mã hoá của tệp |
| `GET` | `/api/secret/chunk` | `?blobId=<32hex>&index=<n>` | — | Tải xuống một khối `.part` để giải mã |
| `GET` | `/api/secret/chunks` | `?blobId=<32hex>` | — | Liệt kê các chỉ số khối đã tải lên của một `blobId` |
| `GET` | `/api/health` | — | — | Kiểm tra trạng thái & lấy cấu hình hạn mức (`maxFileBytes`, `maxVaultBytes`) |

---

## 1. POST /api/secret — Tạo kho lưu trữ mới

**Headers**
- `Authorization: Bearer <authKey>`
- `Content-Type: application/octet-stream`
- `X-ZKV-Blob-Ids: <blobId_1>,<blobId_2>,...` *(bắt buộc khi gửi gói Drive Manifest `0x05`; truyền `none` nếu là Kho trống hoặc mới chỉ có các thư mục rỗng chưa chứa tệp nào)*.
- *(Tương thích ngược: gói `0x03` đơn tệp vẫn dùng `X-ZKV-Blob-Id: <blobId>`)*.

**Response `201`**
```json
{
  "ok": true,
  "id": "110ceb4b4b5810c5fe78756e32c6f7a5",
  "version": 1,
  "size": 12583520,
  "manifestSize": 557,
  "chunkBytes": 12582963,
  "fileCount": 2,
  "expiresAt": 1763513021000,
  "storage": "minio-s3"
}
```

---

## 2. GET /api/secret — Mở kho lưu trữ

Trả về bytes nhị phân của `<id>.zkv` (với kho nhiều tệp, đây chỉ là bản đồ cây thư mục vài KB nên tải cực nhanh).

**Response Headers đáng chú ý**
- `X-ZKV-Version`: số nguyên phiên bản hiện tại của kho (ví dụ `1`, `2`, `3`…) — trình duyệt lưu lại để gửi kèm trong `X-ZKV-If-Version` lúc cập nhật.
- `X-ZKV-Expires`: thời điểm hết hạn (mili-giây Unix).

---

## 3. PUT /api/secret — Cập nhật cây thư mục / Thêm / Đổi tên / Di chuyển / Xoá mục

Mỗi khi người dùng tạo thư mục mới, tải thêm tệp, đổi tên, di chuyển hoặc xoá một nhánh thư mục trong kho, trình duyệt mã hoá lại Drive Manifest (với IV 12B mới) rồi gọi endpoint này.

**Headers**
- `Authorization: Bearer <authKey>`
- `Content-Type: application/octet-stream`
- `X-ZKV-Blob-Ids: <danh sách các blobId còn đang được sử dụng trong kho, hoặc "none">`
- `X-ZKV-If-Version: <phiên bản mà client đang cầm>` *(tuỳ chọn nhưng được UI luôn bật để chống ghi đè)*

**Cơ chế xử lý phía Server:**
1. Nếu `X-ZKV-If-Version` khác `manifest_version` hiện tại trên server → trả ngay **`409 VERSION_CONFLICT`**, giữ nguyên mọi dữ liệu hiện có.
2. Kiểm tra tất cả các `blobId` trong `X-ZKV-Blob-Ids` đều đã tải đủ các khối liên tục `0..N-1` và tổng dung lượng kho không vượt `maxVaultBytes` (mặc định **5 GB**).
3. Ghi đè `<id>.zkv`, tăng `manifest_version` thêm `1`, gia hạn TTL thêm 7 ngày, và **tự động xoá sạch khỏi SQLite + MinIO mọi khối `.part` của những `blobId` không còn nằm trong `X-ZKV-Blob-Ids`**!

**Response `200`**
```json
{
  "ok": true,
  "id": "110ceb4b4b5810c5fe78756e32c6f7a5",
  "version": 2,
  "size": 8389120,
  "manifestSize": 490,
  "chunkBytes": 8388630,
  "fileCount": 1,
  "expiresAt": 1763513990000,
  "storage": "minio-s3"
}
```

---

## 4. PUT & GET /api/secret/chunk — Đẩy và tải từng khối 4 MB

- `PUT /api/secret/chunk?blobId=<32hex>&index=<n>`: đẩy một khối `.part` (`0x04`) lên MinIO tại `<id>/<blobId>/<index>.part`. Kiểm tra khối đơn ≤ `8 MB`, tổng 1 tệp ≤ `2 GB` (`maxTotalBytes`), và tổng toàn kho ≤ `5 GB` (`maxVaultBytes`).
- `GET /api/secret/chunk?blobId=<32hex>&index=<n>`: tải khối `.part` tương ứng về trình duyệt để giải mã.
- `GET /api/secret/chunks?blobId=<32hex>`: trả về `{ ok, id, blobId, uploadedIndices, totalBytes }`.

---

## 5. DELETE /api/secret — Xoá toàn bộ kho

Xoá ngay lập tức `<id>.zkv`, toàn bộ các khối `<id>/<blobId>/*.part` của mọi tệp trong kho trên MinIO S3, và xoá bản ghi trong cả 3 bảng `secrets`, `vault_meta`, `secret_chunks`.

---

## Bảng mã lỗi đầy đủ

| HTTP | `error` | Ý nghĩa |
|---|---|---|
| `400` | `BAD_CONTAINER` | Gói `/api/secret` ngắn hơn 29 byte |
| `400` | `BAD_BLOB_ID` | Thiếu hoặc sai định dạng `blobId` (phải là 32 ký tự hex chữ thường) |
| `400` | `BAD_CHUNK_INDEX` | Chỉ số `index` không hợp lệ |
| `400` | `BAD_CHUNK` | Khối `.part` ngắn hơn 17 byte hoặc byte đầu khác `0x04` |
| `400` | `INCOMPLETE_CHUNKS` | Có tệp trong kho chưa tải lên đủ và liên tục các khối `0..N-1` |
| `400` | `TOO_MANY_FILES` | Vượt quá giới hạn 2.000 tệp trên một kho |
| `401` | `UNAUTHORIZED` | Thiếu hoặc sai `Authorization: Bearer <authKey>` |
| `403` | `FORBIDDEN` | Truy cập đường dẫn ngoài thư mục `public/` |
| `404` | `NOT_FOUND` | Không tìm thấy kho hoặc khối dữ liệu với key này |
| `404` | `EXPIRED` | Kho đã quá hạn 7 ngày và bị xoá |
| `409` | `VERSION_CONFLICT` | Kho vừa được cập nhật từ tab/thiết bị khác (`X-ZKV-If-Version` cũ) |
| `413` | `PAYLOAD_TOO_LARGE` | Vượt hạn mức khối (8 MB), tệp (2 GB) hoặc toàn bộ kho (5 GB) |
| `429` | `RATE_LIMITED` | Vượt giới hạn tần suất gọi API theo IP |
