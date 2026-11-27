# 05 — Hướng dẫn Đọc code

Tài liệu này dẫn bạn đi qua toàn bộ mã nguồn đã được tinh gọn thuần khiết cho kiến trúc **ZK-Vault Drive**.

## Bản đồ các file mã nguồn

```
src/crypto.js      734 dòng   HKDF-SHA256 + chia khối STREAM AEAD (0x04) + cây thư mục Drive (0x05)
src/keycode.js     178 dòng   Mã hoá / giải mã key ZKV1-… (Base64URL, 43 ký tự)
src/s3.js          185 dòng   Client MinIO S3 thuần Node.js (AWS Signature v4)
src/server.js      971 dòng   HTTP API + 3 bảng SQLite + khoá phiên bản 409 + tự động dọn rác
public/app.js     1277 dòng   Giao diện Cloud Drive, tạo/sửa tệp .txt, file.slice(4 MB) & Blob Storage
public/index.html  128 dòng   Cấu trúc HTML không gian làm việc Drive toàn khung
public/style.css   632 dòng   Thiết kế giao diện tối giản, tuân thủ chặt CSP
```

---

## 1. `src/crypto.js` (734 dòng)

Không còn bất kỳ mã dư thừa nào từ các bản thử nghiệm cũ — chỉ gồm 3 phần cốt lõi:
1. **`deriveKeys(rootKey)`:** Dùng `HKDF-SHA256` dẫn xuất `encKey` (`"zkv1/enc"`), `authKey` (`"zkv1/auth"`) và `id` 32 hex.
2. **Chia khối tệp lớn (`createFileCipher`, `buildChunkIvAndAad`, `encryptChunk`, `decryptChunk`):**
   - Ghép `IV_i = noncePrefix (8B) ‖ uint32_be(i) (4B)` và `AAD_i = 0x04 ‖ blobId ‖ uint32_be(i) ‖ isLast`.
   - `splitAndEncryptBytes` & `decryptAndJoinChunks`: tiện ích cắt/ghép mảng byte dùng cho kiểm thử tự động.
3. **Bản đồ Kho (`sanitizeNodeName`, `collectSubtreeIds`, `validateDriveNodes`, `encryptDriveManifest`, `decryptDriveManifest`):**
   - Kiểm chứng cây thư mục liên kết qua `parentId`, phát hiện chu trình (`CYCLE_DETECTED`) và niêm phong bằng `encKey` dưới byte phiên bản `0x05`.

---

## 2. `src/server.js` (971 dòng)

- **3 bảng SQLite:** `secrets` (TTL 7 ngày), `vault_meta` (`manifest_version`), `secret_chunks` (quản lý các mảnh `.part`).
- **`validateDriveManifestRequest(req, id, body)`:** Đòi hỏi mọi bản đồ kho gửi lên đều có byte đầu `0x05` kèm header `X-ZKV-Blob-Ids`, và kiểm tra từng `blobId` có đủ các mảnh liên tục `0..N-1`.
- **`syncAndPurgeVaultBlobs(secretId, keepBlobIds, expiresAt)`:** Giữ lại các khối của những tệp còn mặt trong Manifest mới và xoá sạch khỏi SQLite + MinIO mọi khối của các tệp đã bị xoá hoặc bị thay thế.
- **`sweepExpired()`:** Tự động dọn cả kho quá hạn 7 ngày lẫn các khối `.part` mồ côi bị bỏ dở.

---

## 3. `public/app.js` (1.277 dòng)

1. **Khởi tạo & Mở kho (`createNewVault`, `openVaultByKey`):**
   - Bấm **✨ Tạo kho mới** (hoặc **📤 Tạo kho kèm tệp…**) sinh ngay `rootKey` 32 byte, đẩy Manifest `0x05` lên server và mở thẳng vào không gian Drive.
   - Dán key `ZKV1-…` vào ô `#keyIn` tự động giải mã mở kho sau 250 ms debounce; nút **Đóng kho** xoá sạch khoá khỏi biến RAM.
2. **Trình tạo / xem / sửa tệp văn bản `.txt` (`openTextFileInEditor`, `#noteSaveBtn`):**
   - Bấm **📝 + Tạo tệp .txt** để soạn thảo văn bản không giới hạn số từ rồi mã hoá lưu thành một tệp `.txt` thực thụ ngay trong thư mục đang đứng.
   - Với mọi tệp văn bản (`≤ 2 MB`), bấm vào tên tệp hoặc nút **👁 Xem / Sửa** sẽ tải khối `.part`, giải mã hiện thẳng vào khung soạn thảo; khi lưu cập nhật sẽ đẩy lên `blobId` mới và server tự xoá `blobId` cũ.
3. **Tải tệp lớn không tràn RAM (`uploadBlobBytesInChunks`, `downloadChunkedFileToBlob`):**
   - Chiều tải lên cắt từng lát `4 MB` bằng `file.slice()` qua 3 worker song song.
   - Chiều tải xuống chạy cửa sổ trượt 4 khối, đẩy từng khối giải mã sang `new Blob([plainChunk])` (Browser Blob Storage ngoài JS Heap) trước khi ghép thành tệp hoàn chỉnh.
