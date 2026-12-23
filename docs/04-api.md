# 04 — Đặc tả HTTP API

Tài liệu này mô tả đầy đủ các giao diện lập trình HTTP (**HTTP API**) giữa trình duyệt (`public/app.js`) và máy chủ (`src/server.js`).

> **Cách đọc nhanh cho người mới:** Mỗi API gồm **Method** (*hành động: `GET` lấy, `POST` tạo mới, `PUT` cập nhật toàn phần, `PATCH` sửa 1 phần, `DELETE` xoá*), **Đường dẫn** (`/api/...`), **Header** (*thông tin kèm theo như khoá xác thực `Authorization: Bearer` hoặc nhãn `X-ZKV-*`*), **Query** (*tham số sau dấu `?`*), và **Body** (*dữ liệu nhị phân/JSON gửi lên*). Xem giải thích chi tiết tại [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).

- **Base URL mặc định:** `http://127.0.0.1:8787`
- **Chuẩn xác thực chung:** Mọi API dữ liệu đều dùng `Authorization: Bearer <token Base64URL 43 ký tự>`, trong đó:
  - `vaultAuthKey`: toàn quyền của chủ kho (dẫn xuất từ Master Key `ZKV1-…`).
  - `shareAuthKey`: quyền **chỉ đọc** của người nhận link `#s=…` (không thể gọi các API ghi hay API của kho).
  - `dropAuthKey`: quyền **chỉ gửi vào** của người mở link `#d=…` (không thể đọc danh sách bài hay nội dung trong kho).

---

## 1. Bảng tổng hợp toàn bộ Endpoint

### A. API Kho lưu trữ (yêu cầu `vaultAuthKey`)

| Method | Đường dẫn | Header / Query bắt buộc | Body | Mô tả |
|---|---|---|---|---|
| `POST` | `/api/secret` | *(tuỳ chọn `X-ZKV-TTL`)* · *(legacy: `X-ZKV-Blob-Ids`)* | Framed Body (`application/vnd.zkv.framed+octet-stream`: `[4B metaLen][JSON {"blobIds":[]}][Drive Manifest 0x05 ≤ 10 MB]`) hoặc `0x05` thô | Khởi tạo kho mới (`manifest_version = 1`; trả `409 VAULT_EXISTS` nếu kho đã tồn tại) |
| `GET` | `/api/secret` | — | — | Tải `<id>.zkv`, kèm response header `X-ZKV-Version` & `X-ZKV-Expires` |
| `PUT` | `/api/secret` | `X-ZKV-If-Version` *(bắt buộc, ≥ 1)* *(tuỳ chọn `X-ZKV-TTL`)* · *(legacy: `X-ZKV-Blob-Ids`)* | Framed Body (`[4B metaLen][JSON {"blobIds":[]}][Drive Manifest 0x05 ≤ 10 MB]`) hoặc `0x05` thô | Cập nhật bản đồ kho tuần tự theo khoá kho (`withVaultLock` + CAS), kiểm tra `409` & xếp hàng dọn khối cũ |
| `PATCH` | `/api/secret/expiry` | `X-ZKV-TTL` hoặc JSON `{ "ttlSeconds": <n> }` | *(tuỳ chọn JSON)* | Đổi thời gian tự huỷ (`0` = Không tự huỷ, `60..315360000` giây); chỉ gia hạn khối `committed = 1` |
| `DELETE` | `/api/secret` | — | — | Xoá vĩnh viễn kho, mọi khối `.part`, mọi chia sẻ và hòm nhận gắn với kho |
| `PUT` | `/api/secret/chunk` | `?blobId=<32hex>&index=<n>` | Gói khối `.part` `0x04` (`≤ 8 MB`) | Tải lên một lát cắt tệp (thường `≤ 4 MB` plaintext + 17B) |
| `GET` | `/api/secret/chunk` | `?blobId=<32hex>&index=<n>` | — | Tải xuống một khối `.part` |
| `GET` | `/api/secret/chunks` | `?blobId=<32hex>` | — | Liệt kê các chỉ số khối đã tải lên của `blobId` |

### B. API Chia sẻ Tệp & Thư mục (`#s=…`, chế độ `ro` / `rw`)

| Method | Đường dẫn | Xác thực | Header / Query | Body | Mô tả |
|---|---|---|---|---|---|
| `POST` | `/api/share` | `vaultAuthKey` | `X-ZKV-Share-Id`, `X-ZKV-Share-Kind` (`file`\|`folder`), `X-ZKV-Share-Mode` (`ro`\|`rw` — `rw` chỉ cho `folder`) *(tuỳ chọn `X-ZKV-TTL`)* · *(legacy: `X-ZKV-Blob-Id`/`Ids`)* | Framed Body (`[4B metaLen][JSON {"blobIds":[]}][Share 0x06 ≤ 2 MB]`) hoặc `0x06` thô | Tạo liên kết chia sẻ cho 1 tệp (`ro`) hoặc 1 thư mục (`ro`\|`rw`, tối đa `200`/kho) |
| `PUT` | `/api/share` | `vaultAuthKey` | `X-ZKV-Share-Id`, `X-ZKV-Share-Kind` · *(legacy: `X-ZKV-Blob-Ids`)* | Framed Body (`[4B metaLen][JSON {"blobIds":[]}][Share 0x06 ≤ 2 MB]`) hoặc `0x06` thô | Đồng bộ nội dung mới của thư mục đang chia sẻ (tăng `version`, giữ nguyên link `#s=…`) |
| `GET` | `/api/shares` | `vaultAuthKey` | *(tuỳ chọn `?blobId=<32hex>&kind=file\|folder`)* | — | Liệt kê các liên kết chia sẻ còn hiệu lực để hiển thị trên Share Dashboard |
| `DELETE` | `/api/share` | `vaultAuthKey` | `?shareId=<32hex>` | — | Thu hồi ngay 1 liên kết chia sẻ |
| `DELETE` | `/api/shares` | `vaultAuthKey` | — | — | Thu hồi đồng loạt **toàn bộ** liên kết chia sẻ của kho |
| `GET` | `/api/share` | `shareAuthKey` | — | — | Người nhận tải gói `0x06`, kèm `X-ZKV-Share-Kind`, `X-ZKV-Share-Mode`, `X-ZKV-Share-Version`, `X-ZKV-Share-Expires` |
| `GET` | `/api/share/chunk` | `shareAuthKey` | `?index=<n>` *(kèm `&blobId=<32hex>` nếu chia sẻ thư mục)* | — | Người nhận tải khối `.part` chỉ đọc trong đúng phạm vi được chia sẻ |

### C. API Hòm nhận tệp Zero-Knowledge (`#d=…`)

| Method | Đường dẫn | Xác thực | Header / Query | Body | Mô tả |
|---|---|---|---|---|---|
| `POST` | `/api/drop` | `vaultAuthKey` | `X-ZKV-Drop-Id` *(tuỳ chọn `X-ZKV-TTL`, `X-ZKV-Drop-Max-Items`, `X-ZKV-Drop-Max-File-Bytes`)* | Gói Drop Info `0x08` (`≤ 64 KB`) | Tạo Hòm nhận tệp một chiều (tối đa `100` hòm/kho) |
| `GET` | `/api/drops` | `vaultAuthKey` | — | — | Liệt kê Hòm nhận tệp đang hoạt động & số bài chờ duyệt |
| `DELETE` | `/api/drop` | `vaultAuthKey` | `?dropId=<32hex>` | — | Thu hồi Hòm nhận tệp và xoá sạch mọi bài còn chờ duyệt |
| `GET` | `/api/drop/items` | `vaultAuthKey` | *(tuỳ chọn `?dropId=<32hex>`)* | — | Tải danh sách phong bì `0x07` (`envelopeB64`) chờ chủ kho duyệt |
| `DELETE` | `/api/drop/item` | `vaultAuthKey` | `?itemId=<32hex>` *(thêm `&keepBlob=1` khi đã nhập vào kho)* | — | Đánh dấu đã nhập vào kho (`keepBlob=1`) hoặc từ chối xoá sạch khối |
| `GET` | `/api/drop` | `dropAuthKey` | — | — | Người gửi tải gói `0x08` kèm hạn mức tối đa (`X-ZKV-Drop-Max-File-Bytes`, `X-ZKV-Drop-Max-Total-Bytes`) & số bài còn lại |
| `PUT` | `/api/drop/chunk` | `dropAuthKey` | `?blobId=<32hex>&index=<n>` | Gói khối `.part` `0x04` | Người gửi tải lên khối `≤ 4 MB` (chặn ghi đè `blobId` có sẵn bằng `409 BLOB_CONFLICT`) |
| `POST` | `/api/drop/submit` | `dropAuthKey` | `X-ZKV-Blob-Id` | Phong bì ECIES `0x07` (`≤ 64 KB`) | Chốt nộp bài sau khi đã tải lên liên tục các khối `0..N-1` |

### D. API Hệ thống & Phục vụ Tài nguyên tĩnh

| Method | Đường dẫn | Mô tả |
|---|---|---|
| `GET` | `/api/health` | Trả JSON trạng thái server, backend `minio-s3`, cấu hình `maxFileBytes`, `maxVaultBytes`, `maxGlobalBytes`, `maxGlobalOrphanBytes`, `maxDropBytes`, `maxChunkBytes`, TTL mặc định/min/max |
| `GET` | `/api/ready` | Readiness probe kiểm tra thật kết nối SQLite (`SELECT 1`) và S3/MinIO (`headBucket`, đệm cache `READY_CACHE_MS=3000ms`), trả `200` hoặc `503` kèm số lượng `pendingS3Deletes` |
| `GET` / `HEAD` | `/`, `/*`, `/crypto.js`, `/keycode.js`, `/zip.js`, `/diff.js`, `/search.js` | Phục vụ file tĩnh trong `public/` cùng 5 mô-đun chia sẻ từ `src/` (`SOURCE_ASSETS`) dưới bộ header CSP chặt + `X-Request-Id`. `HEAD` chỉ trả header, không trả body; URL mã hoá lỗi (`URIError`) trả `400 BAD_REQUEST` |

---

## 2. Chi tiết luồng xử lý của các Endpoint quan trọng

### 1. `POST /api/secret` — Khởi tạo Kho mới
- **Headers:** `Authorization: Bearer <vaultAuthKey>`, `Content-Type: application/vnd.zkv.framed+octet-stream`, tuỳ chọn `X-ZKV-TTL: <giây>` (`0` = mặc định không tự huỷ; hoặc `60 .. 315360000`). *(Hỗ trợ tương thích ngược: gửi `Content-Type: application/octet-stream` kèm `X-ZKV-Blob-Ids: <blob1,blob2,...>` hoặc `"none"`.)*
- **Body (Framed):** `[4 byte uint32 BE = metaLen][UTF-8 JSON {"blobIds":[...]} (≤ 256 KB)][Drive Manifest 0x05 (29 byte .. 10 MB)]`. Server tách riêng phần `0x05` để lưu nguyên bản lên S3.
- **Response `201 Created`:**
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

### 2. `PUT /api/secret` — Cập nhật Bản đồ Kho & Thu gom rác chọn lọc
- **Cơ chế xử lý tuần tự trên Server (`withVaultLock` + Transaction Outbox):**
  1. Bắt buộc có header `X-ZKV-If-Version` (số nguyên dương — thiếu hoặc sai định dạng trả `400 BAD_VERSION_HEADER`), đồng thời giữ khoá tuần tự theo từng `secretId` để chặn race condition (TOCTOU) giữa các yêu cầu lưu đồng thời và kiểm tra khớp `vault_meta.manifest_version` — nếu sai lệch trả ngay **`409 VERSION_CONFLICT`**.
  2. Giải nén Framed Body lấy danh sách `blobIds` (bao gồm cả tệp đang hoạt động, `versions[]` lịch sử và `trash[]` còn giữ lại — tối đa `2.000` tệp, không làm phình HTTP Header): mỗi `blobId` phải có đủ và liên tục các khối `0..N-1` (`400 INCOMPLETE_CHUNKS` nếu thiếu bất kỳ mảnh nào).
  3. Lưu gói `<id>.zkv` (`0x05`) mới lên S3, cập nhật `vault_meta` bằng Compare-And-Swap (`manifest_version + 1`), đánh dấu `committed = 1` và gia hạn TTL cho các khối giữ lại trong một SQLite transaction.
  4. **Thu gom rác bền vững (`syncAndPurgeVaultBlobsInTx` + `pending_s3_deletes`):** Mọi khoá S3 cần xoá (khối `.part`, chia sẻ bị thu hồi, kho hết hạn) được ghi vào bảng hàng đợi `pending_s3_deletes` trong cùng transaction trước khi `flushPendingS3Deletes()` thực thi với concurrency giới hạn và retry backoff nếu S3 lỗi tạm thời.

### 3. `PUT /api/share` — Đồng bộ trực tiếp Thư mục đang chia sẻ
- Khi chủ kho thay đổi tệp/thư mục con nằm trong một nhánh thư mục đã chia sẻ từ trước, trình duyệt dùng lại `shareKey` lưu kín trong `folderShares[]` của `<id>.zkv` để đóng gói bản đồ `0x06` mới và gọi `PUT /api/share` kèm `X-ZKV-Share-Id` và Framed Body chứa `blobIds` (hoặc `X-ZKV-Blob-Ids` ở chế độ legacy). Server lưu `shares/<shareId>.zks` (`0x06`), cập nhật bảng `share_blobs` và tăng `version` — người nhận vẫn dùng nguyên link `#s=…` cũ.

### 4. Luồng Hòm nhận tệp (`POST /api/drop` → `PUT /api/drop/chunk` → `POST /api/drop/submit` → `DELETE /api/drop/item`)
- **Người gửi:** Gọi `GET /api/drop` lấy gói `0x08` + hạn mức → tải từng lát `4 MB` lên `PUT /api/drop/chunk?blobId=<32hex>&index=<n>` → gửi phong bì ECIES `0x07` lên `POST /api/drop/submit` kèm header `X-ZKV-Blob-Id`.
- **Chủ kho:** Gọi `GET /api/drop/items` nhận mảng `envelopeB64`, giải mã bằng `privKey` ngay trên trình duyệt:
  - Nếu **Nhập vào kho**: gọi `PUT /api/secret` đưa thông tin tệp vào `<id>.zkv`, sau đó gọi `DELETE /api/drop/item?itemId=<32hex>&keepBlob=1` để chuyển tiếp sở hữu mà không cần tải lại các khối `.part`.
  - Nếu **Từ chối**: gọi `DELETE /api/drop/item?itemId=<32hex>` (không có `keepBlob`) để server xoá sạch phong bì lẫn các khối `.part`.

---

## 3. Hạn mức mặc định & Giới hạn tần suất (Rate Limiting)

Theo cấu hình `DEFAULTS` trong `src/server.js`:
- **Kích thước gói:** Drive Manifest `≤ 10 MB`; khối `.part` đơn lẻ `≤ 8 MB` (chuẩn `4 MB`); Share Manifest `≤ 2 MB`; Drop Info `≤ 64 KB`; Drop Envelope `≤ 64 KB`.
- **Hạn mức kho & Hệ thống:** `2 GB / tệp` (`MAX_FILE_MB=2048`), `5 GB / kho` (`MAX_VAULT_MB=5120`), `50 GB / toàn server` (`MAX_GLOBAL_MB=51200`), `10 GB` khối tải dở chưa gắn kho (`MAX_ORPHAN_MB=10240`), `1 GB / hòm nhận` (`MAX_DROP_MB=1024`), tối đa `10` tệp tải dở đồng thời/hòm (`MAX_DROP_UNSUBMITTED_BLOBS=10`, tự dọn sau `DROP_ORPHAN_TTL_SECONDS=7200` giây), `2.000 tệp / kho`, `10.000 khối / tệp`, `200 chia sẻ / kho`, `100 hòm nhận / kho` (`100` bài mặc định, tối đa `500` bài/hòm).
- **Rate Limit (theo IP):** trong cửa sổ `60` giây tối đa `30` yêu cầu `POST`, `120` yêu cầu `GET`, `1.200` lần `PUT` khối và `2.400` lần `GET` khối; hạn mức dung lượng tải lên theo IP `10 GB / giờ` (`MAX_UPLOAD_MB_PER_HOUR=10240`) *(bật `TRUST_PROXY=1` nếu đứng sau Reverse Proxy)*.

---

## 4. Bảng Mã lỗi đầy đủ

| HTTP | `error` | Nguyên nhân & Cách xử lý |
|---|---|---|
| `400` | `BAD_REQUEST` / `BAD_URL` | Thiếu tham số JSON/header hoặc đường dẫn URL chứa ký tự `%` lỗi mã hoá (`URIError`) |
| `400` | `BAD_CONTAINER` / `BAD_VERSION` / `BAD_VERSION_HEADER` | Gói `/api/secret` ngắn hơn 29 byte, byte đầu khác `0x05`, hoặc thiếu/sai `X-ZKV-If-Version` khi `PUT /api/secret` |
| `400` | `BAD_SHARE_CONTAINER` / `BAD_SHARE_ID` / `BAD_SHARE_KIND` / `BAD_SHARE_MODE` | Gói `0x06` sai định dạng, `shareId` không đúng 32 hex, `kind` khác `file\|folder`, `mode` khác `ro\|rw`, hoặc dùng `mode: rw` cho tệp lẻ |
| `400` | `BAD_DROP_CONTAINER` / `BAD_DROP_ENVELOPE` / `BAD_DROP_ID` / `BAD_DROP_ITEM_ID` / `BAD_DROP_LIMIT` | Gói `0x08` (< 29B) / phong bì `0x07` (< 94B) sai định dạng, sai mã 32 hex hoặc vượt giới hạn cài đặt |
| `400` | `BAD_BLOB_ID` / `BAD_CHUNK` / `BAD_CHUNK_INDEX` / `BAD_TTL` | Sai mã `blobId` 32 hex, khối `.part` sai `0x04` (< 17B), `index` ngoài `0..9999` hoặc `TTL` ngoài phạm vi |
| `400` | `INCOMPLETE_CHUNKS` | Chốt Manifest hoặc Submit Drop khi có `blobId` thiếu mảnh hoặc chỉ số khối không liên tục `0..N-1` |
| `400` | `TOO_MANY_FILES` / `TOO_MANY_SHARES` / `TOO_MANY_DROPS` | Vượt 2.000 tệp, 200 liên kết chia sẻ hoặc 100 hòm nhận trên một kho |
| `401` | `UNAUTHORIZED` | Thiếu header `Authorization: Bearer <token>` hoặc token sai độ dài / không hợp lệ |
| `403` | `DROP_FULL` / `DROP_TOO_MANY_PENDING` / `FORBIDDEN` | Hòm nhận đã đầy số lượt tối đa (tính cả tệp đang tải dở), có quá nhiều tệp tải dở chưa nộp, hoặc truy cập file tĩnh ngoài thư mục cho phép |
| `404` | `NOT_FOUND` / `EXPIRED` | Kho, khối, chia sẻ hoặc hòm nhận không tồn tại, đã bị thu hồi hoặc đã quá hạn TTL |
| `405` | `METHOD_NOT_ALLOWED` | Gửi sai HTTP method tới một endpoint hợp lệ |
| `409` | `VAULT_EXISTS` / `VERSION_CONFLICT` / `BLOB_CONFLICT` / `SHARE_EXISTS` / `DROP_EXISTS` | Kho đã tồn tại khi `POST /api/secret`, phiên bản Manifest bị thiết bị khác cập nhật trước, trùng `blobId` khi tải lên Drop Box, hoặc trùng ID chia sẻ/hòm nhận |
| `413` | `PAYLOAD_TOO_LARGE` / `DROP_QUOTA_EXCEEDED` | Vượt giới hạn dung lượng gói, khối, tệp, toàn kho hoặc tổng dung lượng chờ của hòm nhận tệp |
| `429` | `RATE_LIMITED` / `UPLOAD_QUOTA_EXCEEDED` | Gửi quá giới hạn tần suất trong 1 phút hoặc vượt hạn mức dung lượng tải lên theo giờ của IP |
| `500` | `INTERNAL` | Lỗi hệ thống nội bộ hoặc mất kết nối S3/MinIO (trả thông báo chung ở production, chi tiết ghi ra structured log kèm `X-Request-Id`) |
| `503` | `status: 'shutting_down'` / `ok: false` | `GET /api/ready` trả `503` khi tiến trình đang tắt (`shutting_down`) hoặc kết nối SQLite / S3 chưa sẵn sàng |
| `507` | `STORAGE_FULL` | Dung lượng lưu trữ toàn server (`MAX_GLOBAL_MB`) hoặc khối tạm chưa gắn kho (`MAX_ORPHAN_MB`) đã chạm trần |

👉 Xem giải thích ý nghĩa các khái niệm HTTP/API tại [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).
