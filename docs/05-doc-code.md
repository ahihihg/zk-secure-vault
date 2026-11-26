# 05 — Đọc code

Tài liệu này dẫn bạn đi qua từng file theo đúng thứ tự nên đọc để nắm trọn cơ chế mã hoá chia khối và lưu trữ Hybrid.

## Cây file

```
src/crypto.js     884 dòng   lõi mã hoá (HKDF, AES-256-GCM, gói v1/v2 & STREAM AEAD chia khối v3/v4)
src/keycode.js    178 dòng   định dạng key ZKV1-… (Base64URL, 43 ký tự)
src/s3.js         185 dòng   client MinIO S3 thuần Node.js (AWS Signature v4)
src/server.js     889 dòng   HTTP API + SQLite (secrets & secret_chunks) + MinIO S3 + dọn rác
public/app.js     792 dòng   luồng giao diện: cắt tệp bằng file.slice(4 MB), upload/download đa luồng
public/index.html 121 dòng   giao diện 2 cột Gửi / Nhận + thanh tiến trình <progress>
public/style.css  444 dòng   giao diện & thanh tiến trình tuân thủ CSP chặt
```

## Thứ tự đọc đề xuất

1. `src/crypto.js` — nắm cách dẫn xuất khoá và cách đóng gói cả gói đơn (v1/v2) lẫn tệp lớn chia khối (v3 Manifest + v4 khối `.part`).
2. `src/keycode.js` — hiểu cách mã hoá 32 byte sang chuỗi `ZKV1-…`.
3. `src/s3.js` — hiểu cách ký AWS Signature v4 kết nối MinIO S3 không cần thư viện ngoài.
4. `src/server.js` — xem bảng `secret_chunks`, kiểm tra tính liên tục của các khối và cơ chế tự động dọn rác.
5. `public/app.js` — xem cách trình duyệt xử lý tệp hàng GB mà chỉ dùng vài chục MB RAM.

---

## 1. src/crypto.js

### Các hằng số phiên bản
- `VERSION = 0x01`: gói đơn chỉ chứa văn bản.
- `VERSION_PAYLOAD = 0x02`: gói đơn gộp văn bản + tệp nhỏ (tương thích ngược).
- `VERSION_CHUNKED = 0x03`: gói **Manifest** lưu tại `<id>.zkv`, chứa văn bản + thông tin giải mã tệp chia khối (`name`, `type`, `size`, `blobId`, `fileKey`, `noncePrefix`, `chunkSize`, `totalChunks`).
- `VERSION_CHUNK_PART = 0x04`: gói nhị phân của từng khối `.part` lưu tại `<id>/<blobId>/<i>.part`.
- `DEFAULT_CHUNK_BYTES = 4 * 1024 * 1024` (4 MB bản rõ cho mỗi khối).

### Nhóm hàm STREAM AEAD cho tệp lớn
- **`createFileCipher(options)`**: sinh mới (hoặc khôi phục từ Manifest) bộ thông số riêng cho tệp gồm `fileKey` (32B), `blobId` (32 hex), `noncePrefix` (8B) và `CryptoKey` AES-GCM.
- **`buildChunkIvAndAad(cipher, index, isLast)`**:
  - Ghép `IV` 12 byte = `noncePrefix (8B) ‖ uint32_be(index) (4B)` (không bao giờ trùng IV giữa các khối).
  - Ghép `AAD` 38 byte = `0x04 ‖ ASCII(blobId) ‖ uint32_be(index) ‖ (isLast ? 0x01 : 0x00)` (chống đảo thứ tự khối, chống cắt cụt khối cuối, chống chép khối từ tệp khác).
- **`encryptChunk` & `decryptChunk`**: mã hoá / giải mã một lát cắt 4 MB.
- **`encryptManifest` & `decryptManifest`**: đóng gói / mở gói Manifest v3 bằng `encKey` dẫn xuất từ Master Key `K`.
- **`decryptPayload(container, rootKey)`**: điểm vào thống nhất ở phía nhận — tự động nhận diện `0x01`, `0x02` hoặc `0x03`.
- **`splitAndEncryptBytes` & `decryptAndJoinChunks`**: tiện ích chạy trọn vòng trên mảng byte cho môi trường Node.js và bộ kiểm thử.

---

## 2. src/server.js

### Hai bảng SQLite trong `data/vault.db`
1. `secrets (id, created_at, expires_at)`: giữ nguyên 3 cột cho gói chính `<id>.zkv`.
2. `secret_chunks (secret_id, blob_id, chunk_index, size, created_at, expires_at)`: theo dõi từng khối `<secret_id>/<blob_id>/<chunk_index>.part` trên MinIO. Không lưu tên tệp hay bất kỳ nội dung rõ nào.

### Các hàm xử lý khối quan trọng
- **`handlePutChunk`** (`PUT /api/secret/chunk`): xác thực `authKey` → kiểm tra `blobId`, `index`, byte đầu `0x04` → cộng tổng dung lượng các khối hiện có để chặn nếu vượt `maxTotalBytes` (mặc định **2 GB**) → đẩy lên MinIO và ghi `secret_chunks`.
- **`handleGetChunk`** (`GET /api/secret/chunk`): kiểm tra hạn TTL của cả bản ghi gốc lẫn khối → trả bytes `.part` từ MinIO.
- **`handleListChunks`** (`GET /api/secret/chunks`): trả mảng `uploadedIndices` đã có mặt trên server để hỗ trợ tiếp tục upload khi đứt mạng.
- **`validateManifestBlob`**: khi client gọi `POST` hoặc `PUT /api/secret` với gói `0x03`, server kiểm tra tất cả khối từ `0` đến `N-1` đã tải lên đầy đủ, không bị hổng khối nào ở giữa (`INCOMPLETE_CHUNKS`).
- **`purgeOtherBlobsForSecret` & `purgeAllChunksForSecret` & `sweepExpired`**: đảm bảo mỗi khi người dùng đổi sang tệp mới, gỡ tệp, xoá bản ghi, hết hạn 7 ngày hoặc bỏ dở upload giữa chừng, toàn bộ các file `.part` dư thừa trên MinIO đều được thu dọn sạch sẽ.

---

## 3. public/app.js

### Bí quyết xử lý tệp hàng GB không tràn RAM trình duyệt
1. **Lúc chọn tệp (`#fileIn`, `#editFileIn`):** Tuyệt đối **không** gọi `file.arrayBuffer()` trên cả tệp. Trang chỉ giữ đối tượng tham chiếu `File` của trình duyệt (tốn 0 byte cho nội dung tệp).
2. **Lúc tải lên (`uploadFileInChunks`):**
   - Dùng 3 worker chạy song song (`UPLOAD_CONCURRENCY = 3`).
   - Mỗi worker chỉ cắt đúng một miếng 4 MB từ ổ cứng qua `fileObj.slice(start, end).arrayBuffer()`, mã hoá thành `.part` rồi `PUT` lên server (có tự động retry tối đa 3 lần nếu lỗi mạng tạm thời).
   - Xong miếng nào bộ thu gom rác (GC) giải phóng ngay miếng đó → RAM trình duyệt luôn giữ ở mức thấp (~15–25 MB) dù gửi tệp 2 GB.
3. **Lúc tải xuống (`downloadChunkedFile`):**
   - Tải theo cửa sổ trượt 4 khối mỗi nhịp (`DOWNLOAD_CONCURRENCY = 4`).
   - Ngay khi `ZKCrypto.decryptChunk()` trả về `Uint8Array` 4 MB đã xác thực, hàm gói ngay vào `new Blob([plainChunk])` để trình duyệt chuyển sang vùng nhớ **Blob Storage** (tự động đẩy xuống đĩa tạm nếu tệp lớn, không làm đầy V8 JS Heap!).
   - Cuối cùng ghép `new Blob(partBlobs, { type })` (chỉ nối tham chiếu, không copy lại mảng byte khổng lồ) và kích hoạt tải xuống máy người dùng.

---

## Chỗ dễ sửa hỏng

| Nếu sửa chỗ này | Phải sửa kèm |
|---|---|
| Cấu trúc `AAD` hoặc `NONCE_PREFIX_BYTES` trong `crypto.js` | cả `encryptChunk` và `decryptChunk` đều đi qua `buildChunkIvAndAad()` nên phải giữ đồng bộ nếu có dữ liệu cũ |
| Đường dẫn `<id>/<blobId>/<index>.part` | đồng bộ giữa `chunkObjectKey()` trong `server.js` và các hàm dọn rác `purge*` / `sweepExpired` |
| Đổi CSP `style-src 'self'` | thanh tiến trình đang dùng `<progress value="…">` chuẩn HTML5 để không cần inline `style="width:…"` — tránh sửa sang inline style làm vi phạm CSP |
