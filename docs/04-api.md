# 04 — API

Base URL: `http://127.0.0.1:8787`

Mọi endpoint dữ liệu đều yêu cầu header:

```
Authorization: Bearer <authKey Base64URL, 43 ký tự>
```

`authKey` là giá trị dẫn xuất từ key người dùng (xem [02-thuật toán](02-thuat-toan.md#bước-2--dẫn-xuất-ba-giá-trị-bằng-hkdf)), **không phải** key `ZKV1-…`.

## Tổng quan các Endpoint

| Method | Đường dẫn | Query / Header phụ | Body | Trả về |
|---|---|---|---|---|
| `POST` | `/api/secret` | `X-ZKV-Blob-Id` (nếu là gói v3) | gói v1, v2 hoặc Manifest v3 (29 B – 25 MB) | `201` + JSON |
| `GET` | `/api/secret` | — | — | `200` + bytes `<id>.zkv` |
| `PUT` | `/api/secret` | `X-ZKV-Blob-Id` (nếu là gói v3) | gói v1, v2 hoặc Manifest v3 mới | `200` + JSON |
| `DELETE` | `/api/secret` | — | — | `200` + JSON |
| `PUT` | `/api/secret/chunk` | `?blobId=<32hex>&index=<n>` | gói khối `.part` (`0x04`, 17 B – 8 MB) | `201` + JSON |
| `GET` | `/api/secret/chunk` | `?blobId=<32hex>&index=<n>` | — | `200` + bytes `.part` |
| `GET` | `/api/secret/chunks` | `?blobId=<32hex>` | — | `200` + JSON danh sách khối |
| `GET` | `/api/health` | — | — | `200` + JSON |

---

## 1. PUT /api/secret/chunk

Tải lên một khối bản mã `.part` của tệp lớn trước khi chốt Manifest.

**Query Parameters**
- `blobId`: chuỗi 32 ký tự hex chữ thường (`/^[0-9a-f]{32}$/`) do client sinh ngẫu nhiên cho tệp.
- `index`: số nguyên không âm (`0 <= index < 10000`), chỉ số thứ tự của khối.

**Body:** Gói nhị phân có byte đầu `0x04` (`VERSION_CHUNK_PART`) theo sau là `ciphertext ‖ 16B GCM tag`.

**Response `201`**
```json
{
  "ok": true,
  "id": "110ceb4b4b5810c5fe78756e32c6f7a5",
  "blobId": "8f3a9c1204e7b5d19a003ef812cd4490",
  "index": 0,
  "size": 4194321,
  "storage": "minio-s3"
}
```

**Giới hạn**
- Mỗi khối tối đa **8 MB** (`maxChunkBytes`, khối chuẩn 4 MB bản rõ tạo ra `4.194.321` byte bản mã).
- Tổng kích thước các khối của cùng một `blobId` tối đa **2 GB** (`maxTotalBytes`, đổi được bằng biến môi trường `MAX_FILE_MB`).
- Tối đa **1.200 lượt tải khối lên / phút / IP**.

---

## 2. GET /api/secret/chunks

Kiểm tra các chỉ số khối đã được lưu trên server cho một `blobId` (phục vụ tiếp tục upload / resume khi mạng chập chờn).

**Query Parameters:** `?blobId=<32hex>`

**Response `200`**
```json
{
  "ok": true,
  "id": "110ceb4b4b5810c5fe78756e32c6f7a5",
  "blobId": "8f3a9c1204e7b5d19a003ef812cd4490",
  "uploadedIndices": [0, 1, 2],
  "totalBytes": 12582963
}
```

---

## 3. GET /api/secret/chunk

Tải về đúng một khối bản mã `.part` từ MinIO S3.

**Query Parameters:** `?blobId=<32hex>&index=<n>`

**Response `200`:** `application/octet-stream` chứa bytes của `<id>/<blobId>/<index>.part`.

---

## 4. POST /api/secret

Lưu gói chính `<id>.zkv` (gói v1 chỉ văn bản, gói v2 tệp nhỏ, hoặc gói Manifest v3 của tệp lớn chia khối).

**Header**

| Header | Giá trị |
|---|---|
| `Authorization` | `Bearer <authKey>` |
| `Content-Type` | `application/octet-stream` |
| `X-ZKV-Blob-Id` | `<32hex>` *(bắt buộc nếu body là gói Manifest v3 có byte đầu `0x03`)* |

Khi có `X-ZKV-Blob-Id`, server kiểm tra tất cả các khối của `blobId` đó phải liên tục từ `0` đến `N-1` (không bị khuyết khối nào ở giữa), đồng bộ hạn TTL 7 ngày cho các khối và dọn sạch các `blobId` cũ (nếu ghi đè).

**Response `201`**
```json
{
  "ok": true,
  "id": "110ceb4b4b5810c5fe78756e32c6f7a5",
  "size": 12583210,
  "manifestSize": 247,
  "chunkBytes": 12582963,
  "expiresAt": 1763513021000,
  "storage": "minio-s3"
}
```

---

## 5. GET /api/secret

Trả lại bytes của `<id>.zkv`. Với tệp lớn chia khối, response này chỉ nặng vài trăm byte (chứa Manifest đã mã hoá) nên trả về tức thì.

---

## 6. PUT /api/secret

Cập nhật nội dung cho bản ghi **đã tồn tại** với cùng key cũ:
- Nếu gửi kèm `X-ZKV-Blob-Id: <blobId>` (giữ nguyên `blobId` hiện tại khi chỉ sửa text, hoặc truyền `newBlobId` khi đổi tệp mới): server gia hạn TTL thêm 7 ngày cho `blobId` được chọn và **tự động xoá sạch các khối `.part` của mọi `blobId` cũ khác**.
- Nếu gửi gói v1 không có `X-ZKV-Blob-Id` (gỡ bỏ tệp đính kèm): server tự động xoá sạch mọi khối `.part` từng gắn với `id` đó.

---

## 7. DELETE /api/secret

Xoá ngay lập tức `<id>.zkv`, toàn bộ các khối `<id>/<blobId>/*.part` trên MinIO S3, và các dòng tương ứng trong cả hai bảng `secrets` & `secret_chunks` của SQLite.

---

## 8. GET /api/health

```json
{
  "ok": true,
  "service": "zk-vault",
  "storage": "minio-s3",
  "maxFileBytes": 2147483648,
  "maxChunkBytes": 8388608,
  "time": 1762900000000
}
```

---

## Mã lỗi

| HTTP | `error` | Khi nào |
|---|---|---|
| `400` | `BAD_CONTAINER` | gói `/api/secret` ngắn hơn 29 byte |
| `400` | `BAD_BLOB_ID` | thiếu hoặc sai định dạng `blobId` 32 ký tự hex |
| `400` | `BAD_CHUNK_INDEX` | `index` không phải số nguyên hợp lệ (`0..9999`) |
| `400` | `BAD_CHUNK` | khối `.part` ngắn hơn 17 byte hoặc byte đầu khác `0x04` |
| `400` | `INCOMPLETE_CHUNKS` | chốt Manifest v3 khi chưa tải lên đủ và liên tục các khối `0..N-1` |
| `401` | `UNAUTHORIZED` | thiếu/sai header `Authorization: Bearer …` |
| `403` | `FORBIDDEN` | đường dẫn thoát khỏi thư mục `public` |
| `404` | `NOT_FOUND` | không có `id` hoặc khối này |
| `404` | `EXPIRED` | bản ghi đã quá hạn 7 ngày |
| `405` | `METHOD_NOT_ALLOWED` | sai HTTP method |
| `413` | `PAYLOAD_TOO_LARGE` | khối đơn vượt 8 MB, gói đơn vượt 25 MB, hoặc tổng các khối vượt 2 GB |
| `429` | `RATE_LIMITED` | vượt hạn mức request mỗi phút |
| `500` | `INTERNAL` | lỗi không lường trước |
