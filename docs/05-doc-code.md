# 05 — Hướng dẫn Đọc code

Tài liệu này dẫn bạn đi qua toàn bộ mã nguồn của **ZK-Vault Drive**.

## Bản đồ các file mã nguồn

```
src/crypto.js      936 dòng   HKDF-SHA256 + STREAM AEAD (0x04) + Drive (0x05) + Share Read-Only (0x06)
src/keycode.js     178 dòng   Mã hoá / giải mã key ZKV1-… (Base64URL, 43 ký tự)
src/s3.js          185 dòng   Client MinIO / Cloudflare R2 / S3 thuần Node.js (AWS Signature v4)
src/server.js     1509 dòng   HTTP API + 4 bảng SQLite + Optimistic Locking 409 + TTL + Share + Dọn rác
public/app.js     2756 dòng   Cloud Drive UI, file.slice(4 MB), showSaveFilePicker, Preview & Share #s=…
public/index.html  560 dòng   Cấu trúc HTML Drive Workspace, modal Preview ảnh/PDF, modal Share & trang #s=…
public/style.css  1819 dòng   Thiết kế giao diện tối giản, zoom/xoay ảnh bằng CSS class (tuân thủ chặt CSP)
```

---

## 1. `src/crypto.js` (936 dòng)

Gồm 4 phần cốt lõi:
1. **`deriveKeys(rootKey)`:** Dùng `HKDF-SHA256` dẫn xuất `encKey` (`"zkv1/enc"`), `authKey` (`"zkv1/auth"`) và `id` 32 hex.
2. **Chia khối tệp lớn (`createFileCipher`, `buildChunkIvAndAad`, `encryptChunk`, `decryptChunk`):**
   - Ghép `IV_i = noncePrefix (8B) ‖ uint32_be(i) (4B)` và `AAD_i = 0x04 ‖ blobId ‖ uint32_be(i) ‖ isLast`.
   - `splitAndEncryptBytes` & `decryptAndJoinChunks`: tiện ích cắt/ghép mảng byte dùng cho kiểm thử tự động.
3. **Bản đồ Kho (`sanitizeNodeName`, `collectSubtreeIds`, `validateDriveNodes`, `encryptDriveManifest`, `decryptDriveManifest`):**
   - Kiểm chứng cây thư mục liên kết qua `parentId`, phát hiện chu trình (`CYCLE_DETECTED`) và niêm phong bằng `encKey` dưới byte phiên bản `0x05`.
4. **Chia sẻ Chỉ đọc (`deriveShareKeys`, `validateSharePayload`, `encryptShareManifest`, `decryptShareManifest`):**
   - Dẫn xuất `shareEncKey` (`"zkv1/share/enc"`), `shareAuthKey` (`"zkv1/share/auth"`) và `shareId` tách miền hoàn toàn với kho gốc, niêm phong gói `0x06` (`shares/<shareId>.zks`).

---

## 2. `src/s3.js` (185 dòng)

- Client S3 thuần Node.js tự cài đặt chuẩn ký **AWS4-HMAC-SHA256** (không phụ thuộc SDK ngoài).
- Đọc cấu hình từ biến môi trường `S3_ENDPOINT`, `S3_BUCKET`, `S3_REGION`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, tương thích trực tiếp với Docker MinIO, `minio.exe` đơn lẻ và Cloudflare R2.

---

## 3. `src/server.js` (1.509 dòng)

- **4 bảng SQLite:** `secrets` (TTL tuỳ chỉnh, mặc định `0` = không tự huỷ), `vault_meta` (`manifest_version`), `secret_chunks` (quản lý các mảnh `.part`), và `shares` (quản lý các liên kết chia sẻ chỉ đọc theo `share_id`, `secret_id`, `blob_id`).
- **`validateDriveManifestRequest(req, id, body)`:** Đòi hỏi mọi bản đồ kho gửi lên đều có byte đầu `0x05` kèm header `X-ZKV-Blob-Ids`, và kiểm tra từng `blobId` có đủ các mảnh liên tục `0..N-1`.
- **`syncAndPurgeVaultBlobs(secretId, keepBlobIds, expiresAt)`:** Xoá sạch khỏi SQLite + S3 mọi khối `.part` của các tệp vừa bị gỡ, đồng thời thu hồi các liên kết chia sẻ trỏ tới `blobId` đó.
- **`ensureMinioReady(s3Client)`:** Kiểm tra kết nối S3 trước; tự động bỏ qua `docker compose up -d` khi `AUTO_START_MINIO=0` hoặc khi `S3_ENDPOINT` là máy chủ từ xa (như Cloudflare R2).
- **`sweepExpired()`:** Chạy mỗi 10 phút dọn kho hết hạn, liên kết chia sẻ hết hạn và khối `.part` mồ côi quá 24 giờ.

---

## 4. `public/app.js` (2.756 dòng)

1. **Khởi tạo, Mở kho & Hẹn giờ tự huỷ (`createNewVault`, `openVaultByKey`, `PATCH /api/secret/expiry`):**
   - Bấm **Tạo kho mới** sinh ngay `rootKey` 32 byte, đẩy Manifest `0x05` lên server (mặc định Không tự huỷ) và mở thẳng vào không gian Drive.
   - Dán key `ZKV1-…` vào ô `#keyIn` tự động giải mã mở kho sau 250 ms debounce; nút **Đóng kho** xoá sạch khoá khỏi RAM.
2. **Trình tạo / xem / sửa tệp văn bản `.txt` (`openTextFileInEditor`, `#noteSaveBtn`):**
   - Tạo và chỉnh sửa tệp văn bản (`≤ 2 MB`) ngay trong thư mục; mỗi lần lưu tạo `blobId` mới và server tự xoá `blobId` cũ.
3. **Xem trước an toàn ảnh & PDF (`openFilePreview`, `verifyDecryptedPreviewMime`, `closeFilePreview`):**
   - Hỗ trợ ảnh `≤ 25 MB` (zoom/xoay bằng CSS class không vi phạm CSP) và PDF `≤ 50 MB` trong `<iframe>`.
   - Kiểm chứng **magic bytes** đầu tệp sau giải mã để chặn tệp HTML/JS giả mạo `.pdf`/`.png`, và tự động gọi `URL.revokeObjectURL()` khi đóng modal.
4. **Chia sẻ riêng lẻ 1 tệp Read-Only (`openShareModal`, `createShareLink`, `openSharedLinkFromHash`):**
   - Sinh `shareKey` ngẫu nhiên đưa vào URL fragment `#s=...`, đẩy gói `0x06` lên server, quản lý & thu hồi liên kết ngay trong hộp thoại.
   - Khi mở link `#s=...`, trình duyệt hiển thị trang chia sẻ cách ly hoàn toàn (chỉ đọc), không lộ bất kỳ thông tin nào của kho gốc.
5. **Tải lên & Tải xuống tệp lớn không tràn RAM (`uploadBlobBytesInChunks`, `downloadChunkedFileToWritable`, `openDiskSaveHandle`):**
   - Chiều tải lên: cắt từng lát `4 MB` bằng `file.slice()` qua 3 worker song song.
   - Chiều tải xuống: mở hộp thoại lưu qua **File System Access API (`window.showSaveFilePicker`)**, tải & giải mã song song từng lô 4 khối (≤ 16 MB), ghi tuần tự từng khối thẳng vào `FileSystemWritableFileStream` rồi giải phóng RAM ngay (`writable.abort()` nếu phát hiện lỗi giải mã hoặc sai kích thước).
