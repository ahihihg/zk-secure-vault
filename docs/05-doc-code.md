# 05 — Hướng dẫn Đọc Mã nguồn

Tài liệu này là bản đồ dẫn đường giúp bạn đọc hiểu toàn bộ mã nguồn của **ZK-Vault Drive** từ tổng quan đến từng hàm quan trọng, kể cả khi bạn mới tiếp cận dự án lần đầu.

> **Mẹo đọc hiệu quả:** Các tệp trong `src/` dùng mẫu **UMD** *(Universal Module Definition — viết một lần, dùng được trực tiếp trên cả Node.js lẫn trình duyệt qua `SOURCE_ASSETS` mà không cần Webpack/Vite)*. Mọi thuật ngữ thiết kế được giải thích chi tiết trong [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).

---

## Lộ trình đọc gợi ý theo 5 chặng (Từ dễ đến sâu)

1. **Chặng 1 — Làm quen cách định dạng Key (`src/keycode.js` — 178 dòng):** Đọc phần biến đổi qua lại giữa 32 byte ngẫu nhiên và chuỗi `ZKV1-…` 48 ký tự Base64URL.
2. **Chặng 2 — Hiểu lõi mật mã & cấu trúc gói tin (`src/crypto.js` — 1.896 dòng):** Đọc cách dẫn xuất khoá HKDF, cấu trúc 5 gói nhị phân `0x04..0x08`, kiểm chứng cây thư mục, vòng đời phiên bản, Thùng rác và ECIES P-256.
3. **Chặng 3 — Khám phá 4 mô-đun thuật toán & S3 thuần JS (`s3.js`, `zip.js`, `diff.js`, `search.js`):** Mỗi tệp đứng khá độc lập (196–522 dòng), rất dễ đọc tách rời từng chức năng.
4. **Chặng 4 — Đọc Backend lưu trữ & bảo mật HTTP (`src/server.js` — 2.521 dòng):** Hiểu cách 8 bảng SQLite phối hợp với MinIO/R2, chống ghi đè `409`, thu gom rác GC và bảo vệ API.
5. **Chặng 5 — Đọc Giao diện & Điều khiển trình duyệt (`public/index.html`, `style.css`, `app.js`):** Nắm luồng tương tác người dùng, truyền luồng 3/4 worker song song và các kỹ thuật tuân thủ CSP chặt.

---

## Bản đồ tổng quan 10 tệp mã nguồn cốt lõi

```text
src/keycode.js     (178 dòng)   Mã hoá / giải mã key ZKV1-… (Base64URL chuẩn tắc 43 ký tự)
src/crypto.js    (1.896 dòng)   Lõi mật mã: HKDF + 0x04 STREAM AEAD + 0x05 Drive + 0x06 Share + 0x07/0x08 Drop Box
src/s3.js          (196 dòng)   Client MinIO / Cloudflare R2 / S3 thuần Node.js (AWS4-HMAC-SHA256 + Timeout)
src/zip.js         (522 dòng)   Streaming ZIP (STORE + CRC-32 IEEE 802.3 + UTF-8 + ZIP64) & Multi-Select
src/diff.js        (418 dòng)   So sánh văn bản LCS DP + Myers O((N+M)D) + Inline Token Diff tiếng Việt
src/search.js      (436 dòng)   Tìm kiếm mờ tiếng Việt (NFD + Damerau–Levenshtein) & xếp hạng Frecency
src/server.js    (2.521 dòng)   HTTP API + 8 bảng SQLite + Optimistic Locking 409 + TTL + GC + Hardening
public/index.html  (993 dòng)   Cấu trúc HTML Drive Workspace, #dropStage, #versionModal, #shareDashboardModal
public/style.css (3.059 dòng)   Hệ thống giao diện CSS thuần (Block/List, Diff, Drop Box, Light/Dark, chặt CSP)
public/app.js    (6.739 dòng)   Logic Client: 0 byte localStorage, đa luồng, Preview, Diff, Share, Drop Box, Trash
```

---

## 1. `src/keycode.js` & `src/crypto.js` — Trái tim Mật mã

### `src/keycode.js`
- `encode(bytes)` / `decode(input)`: chuyển đổi chuẩn tắc giữa mảng 32 byte và chuỗi `ZKV1-<43 ký tự Base64URL>`; tự xử lý tiền tố viết thường/khoảng trắng khi dán nhưng phân biệt hoa-thường phần Base64URL và từ chối bit đệm thừa.
- `isValid(input)`: kiểm tra nhanh key hợp lệ mà không ném lỗi ra ngoài.

### `src/crypto.js`
Gồm 6 khối hàm logic chính:
1. **`deriveKeys(rootKey)`:** Dùng `HKDF-SHA256` tạo `encKey` (`"zkv1/enc"`), `authKey` (`"zkv1/auth"`) và `id` 32 ký tự hex.
2. **Mã hoá theo khối `0x04` (`createFileCipher`, `buildChunkIvAndAad`, `encryptChunk`, `decryptChunk`):** Ghép `IV_i = noncePrefix (8B) ‖ uint32_be(i)` và `AAD_i = 0x04 ‖ blobId ‖ uint32_be(i) ‖ isLast`; kèm `splitAndEncryptBytes` / `decryptAndJoinChunks` phục vụ unit test.
3. **Bản đồ Kho `0x05` (`sanitizeNodeName`, `collectSubtreeIds`, `validateDriveNodes`, `validateDriveTrash`, `purgeExpiredTrashEntries`, `validateRecentAccess`, `encryptDriveManifest`, `decryptDriveManifest`):**
   - Kiểm chứng cây thư mục không trùng ID, không sai `parentId`, không tạo chu trình (`CYCLE_DETECTED`).
   - Giữ `trash[]` tối đa `DEFAULT_TRASH_RETENTION_MS` (30 ngày, giữ nguyên cả `versions[]` bên trong), lọc liên kết mồ côi khỏi `folderShares[]`, `fileShares[]`, `folderDrops[]`, giới hạn `versions[]` tối đa `10` bản và `recentAccess[]` tối đa `20` mục, rồi hợp nhất toàn bộ `blobId` còn sống vào `blobIds`.
4. **Vòng đời Phiên bản (`pushFileVersionSnapshot`, `restoreFileVersion`, `deleteFileVersion`):** Lưu bản chụp cũ khi ghi đè, khôi phục không làm mất bản hiện hành và xoá chọn lọc bản cũ.
5. **Chia sẻ Chỉ đọc `0x06` (`deriveShareKeys`, `buildFolderShareSubtree`, `validateSharePayload`, `encryptShareManifest`, `decryptShareManifest`):** Tách miền khoá hoàn toàn khỏi kho gốc; `buildFolderShareSubtree()` trích nhánh con đưa cấp đầu về `"root"` và loại bỏ `version`/`versions[]` để giữ cách ly lịch sử.
6. **Hòm nhận tệp ECIES `0x07`/`0x08` (`generateDropKeyPair`, `deriveDropKeys`, `encryptDropInfo`, `decryptDropInfo`, `encryptDropEnvelope`, `decryptDropEnvelope`):** Sinh cặp khoá ECDH P-256 (`privKey` cất trong `folderDrops[]`), mã hoá hộp hiển thị `0x08` và phong bì nộp tệp dùng khoá tạm `0x07`.

---

## 2. Bốn mô-đun Thuật toán & Lưu trữ S3 (`zip.js`, `diff.js`, `search.js`, `s3.js`)

- **`src/zip.js`:**
  - `crc32Init()`, `crc32Update()`, `crc32Final()`, `crc32()`: tính mã kiểm lỗi IEEE 802.3 theo từng mảnh dữ liệu.
  - `collectFolderEntries()` & `collectSelectedEntries()`: gom toàn bộ cây thư mục (kể cả thư mục rỗng) hoặc tập hợp nhiều mục đã chọn (tự khử trùng thư mục con và đổi tên khi trùng ở cấp gốc), mọi đường dẫn qua `normalizeZipPath()`.
  - `createStreamingZipWriter()`: xuất trực tiếp từng header + dữ liệu + Data Descriptor (+ ZIP64 nếu cần) vào `WritableStream` mà không phình RAM.
- **`src/diff.js`:**
  - `diffLines(oldText, newText)`: cắt tiền/hậu tố giống nhau, chọn `computeLcsOpsDP()` (khi ≤ `2.500.000` ô) hoặc `computeMyersOps()` (`O((N+M)D)` khi tệp dài), dựng bảng Side-by-Side và tính tỷ lệ tương đồng Dice–LCS.
  - `diffLineTokens()`: tách từng từ tiếng Việt (`tokenizeLine`) để tô nổi bật thay đổi nội dòng.
- **`src/search.js`:**
  - `normalizeVietnamese()`: đưa về NFD, bỏ dấu thanh, quy `đ/Đ → d` và tạo bảng ánh xạ vị trí ngược.
  - `damerauLevenshtein()` & `matchSubsequence()`: tính khoảng cách lỗi gõ phím (bao gồm đổi chỗ 2 chữ kề nhau) và khớp chuỗi con rời.
  - `searchDriveNodes()` & `rankRecentlyOpened()`: tìm đa từ khoá + lọc theo loại (`getFileCategory`) và chấm điểm **Frecency** bán rã theo hàm mũ.
- **`src/s3.js`:**
  - `createS3Client()`: tự tính chữ ký `AWS4-HMAC-SHA256`, cung cấp `ensureBucket()`, `putObject()`, `getObject()`, `deleteObject()`, hỗ trợ `S3_TIMEOUT_MS` bằng `AbortSignal.timeout`.

---

## 3. `src/server.js` — Backend Hybrid & Hardening

- **Quản lý 8 bảng SQLite trong `data/vault.db`:** `secrets`, `vault_meta`, `secret_chunks` (có cột `committed` phân biệt khối đã gắn vào kho với khối tải dở), `shares`, `share_blobs`, `drops`, `drop_items`, `drop_blobs`.
- **`validateDriveManifestRequest()`:** Kiểm tra gói `0x05`, header `X-ZKV-Blob-Ids` và xác minh từng `blobId` có đủ liên tục các mảnh `0..N-1`.
- **`handleUpdateShare()` (`PUT /api/share`):** Cho phép chủ kho cập nhật nội dung gói chia sẻ thư mục `0x06` khi có thay đổi mà giữ nguyên URL `#s=…`.
- **`syncAndPurgeVaultBlobs()` & `sweepExpired()`:** Dọn sạch khối không còn nằm trong `X-ZKV-Blob-Ids` ngay lúc cập nhật kho (trừ khối nằm trong `drop_blobs`), thu hồi chia sẻ trỏ tới khối đã xoá, và chạy nền mỗi 10 phút quét kho/chia sẻ/drop quá hạn cùng khối mồ côi quá 24 giờ.
- **`ensureMinioReady()`:** Chỉ chạy `docker compose up -d` khi kết nối MinIO cục bộ thất bại và `AUTO_START_MINIO !== '0'`; tự động bỏ qua Docker nếu trỏ tới S3/R2 từ xa.
- **Bảo mật HTTP (`SOURCE_ASSETS`, `resolveStatic`, `serveStatic`):** Phục vụ 5 tệp chia sẻ từ `src/` dưới CSP chặt (`script-src 'self'`), chặn thoát thư mục bằng `rootDir + path.sep`, trả `400` khi `URIError` và trả rỗng body cho `HEAD`.

---

## 4. `public/app.js` — Điều phối Phía Trình duyệt

1. **Khởi tạo, Mở kho & Hẹn giờ (`createNewVault`, `openVaultByKey`, `PATCH /api/secret/expiry`):** Dán key vào `#keyIn` tự động mở sau 250 ms **debounce**; nút **Đóng kho** xoá trắng toàn bộ khoá khỏi RAM.
2. **Giao diện Block/List, Tìm mờ & Mở gần đây (`renderDriveWorkspace`, `renderRecentSection`, `flushRecentAccessToManifest`):** Chuyển đổi `driveViewMode = 'grid' | 'list'` độc lập với `driveViewTab = 'drive' | 'trash'`; gõ `/` tìm mờ và highlight bằng `createElement`/`textContent`; đồng bộ `recentAccess[]` qua **Piggyback Sync** (ghép ké lúc lưu kho hoặc tự đẩy sau 10 giây / khi đóng kho).
3. **Soạn `.txt`, Lịch sử Phiên bản & Diff (`openTextFileInEditor`, `openVersionModal`, `runVersionDiff`, `restoreVersionForFile`, `deleteVersionForFile`):** Xem và so sánh 2 cột Side-by-Side bằng `ZKDiff`, khôi phục bản cũ không mất lịch sử.
4. **Xem trước An toàn Ảnh & PDF (`openFilePreview`, `verifyDecryptedPreviewMime`, `closeFilePreview`):** Kiểm tra magic bytes chặn tệp HTML/JS đội lốt, điều khiển zoom/xoay bằng CSS class tĩnh không vi phạm CSP, và gọi `URL.revokeObjectURL()` khi đóng.
5. **Chia sẻ & Đồng bộ Thư mục (`openShareModal`, `syncAffectedFolderShares`, `openSharedLinkFromHash`):** Tạo và quản lý link `#s=…`, tự gọi `PUT /api/share` mỗi khi thư mục đang chia sẻ biến động.
6. **Share Dashboard, Chọn nhiều & Thùng rác (`openShareDashboardModal`, `downloadSelectedAsZip`, `openBatchMoveAction`, `restoreTrashEntries`, `purgeTrashEntries`):** Chọn nhiều bằng `selectedNodeIds`, nút xác nhận 2 bước (`.is-confirm-armed`), tính hạn mức `computeVaultTotalBytes(driveNodes, driveTrash)`.
7. **Hòm nhận tệp (`openDropModal`, `refreshPendingDropItems`, `importPendingDropItems`, `openDropLinkFromHash`, `uploadFilesToDropBox`):** Chủ kho duyệt/nhập bài trong `O(1)` từ banner; người gửi chạy trên màn hình cách ly `#dropStage`.
8. **Truyền tải Tệp lớn & Fallback (`uploadBlobBytesInChunks`, `downloadChunkedFileToWritable`, `streamEntriesToZipWritable`, `openDiskSaveHandle`):** Upload 3 luồng, download 4 luồng ghi thẳng ra đĩa qua `showSaveFilePicker` (`writable.abort()` nếu lỗi xác thực), và tự chuyển sang Blob fallback `≤ 250 MB` (`MAX_FALLBACK_DOWNLOAD_BYTES`) trên trình duyệt chưa hỗ trợ `showSaveFilePicker`.

👉 Xem chi tiết từng thuật ngữ lập trình sử dụng trong bài tại [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).
