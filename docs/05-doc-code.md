# 05 — Hướng dẫn Đọc code

Tài liệu này dẫn bạn đi qua toàn bộ mã nguồn của **ZK-Vault Drive**.

## Bản đồ các file mã nguồn

```
src/crypto.js     Lõi mật mã: HKDF-SHA256 + STREAM AEAD (0x04) + Drive (0x05, versions, recentAccess) + Share (0x06)
src/keycode.js    Mã hoá / giải mã key ZKV1-… (Base64URL, 43 ký tự)
src/zip.js        Đóng gói ZIP truyền luồng (Streaming ZIP STORE + CRC-32 + ZIP64, UTF-8)
src/diff.js       Thuật toán so sánh văn bản LCS DP + Myers O((N+M)D) + Inline Token Diff
src/search.js     Tìm kiếm mờ tiếng Việt (NFD + Damerau-Levenshtein + Fuzzy) & Frecency Ranking
src/s3.js         Client MinIO / Cloudflare R2 / S3 thuần Node.js (AWS Signature v4)
src/server.js     HTTP API + 5 bảng SQLite + Optimistic Locking 409 + TTL + Share File/Folder + Dọn rác
public/app.js     Giao diện Block/Danh sách, tìm kiếm mờ, Mở gần đây, Lịch sử/Diff, Preview & Share #s=…
public/index.html Cấu trúc HTML Drive Workspace, modal Lịch sử & Diff, modal Preview, modal Share & trang #s=…
public/style.css  Thiết kế giao diện Google Drive Block, Diff, Light/Dark & zoom/xoay ảnh bằng CSS class (chặt CSP)
```

---

## 1. `src/crypto.js`

Gồm 5 phần cốt lõi:
1. **`deriveKeys(rootKey)`:** Dùng `HKDF-SHA256` dẫn xuất `encKey` (`"zkv1/enc"`), `authKey` (`"zkv1/auth"`) và `id` 32 hex.
2. **Chia khối tệp lớn (`createFileCipher`, `buildChunkIvAndAad`, `encryptChunk`, `decryptChunk`):**
   - Ghép `IV_i = noncePrefix (8B) ‖ uint32_be(i) (4B)` và `AAD_i = 0x04 ‖ blobId ‖ uint32_be(i) ‖ isLast`.
   - `splitAndEncryptBytes` & `decryptAndJoinChunks`: tiện ích cắt/ghép mảng byte dùng cho kiểm thử tự động.
3. **Bản đồ Kho (`sanitizeNodeName`, `collectSubtreeIds`, `validateDriveNodes`, `validateRecentAccess`, `encryptDriveManifest`, `decryptDriveManifest`):**
   - Kiểm chứng cây thư mục liên kết qua `parentId`, phát hiện chu trình (`CYCLE_DETECTED`), kiểm chứng `versions[]` (tối đa 10 bản cũ/tệp) & `recentAccess[]` (tối đa 20 mục) và niêm phong bằng `encKey` dưới byte phiên bản `0x05`.
4. **Vòng đời Phiên bản tệp (`pushFileVersionSnapshot`, `restoreFileVersion`, `deleteFileVersion`):**
   - Lưu snapshot bản cũ khi cập nhật, khôi phục không phá huỷ (đẩy bản hiện tại thành snapshot mới và tránh trùng `blobId`) và xoá chọn lọc bản cũ.
5. **Chia sẻ Chỉ đọc Tệp & Thư mục (`deriveShareKeys`, `buildFolderShareSubtree`, `validateSharePayload`, `encryptShareManifest`, `decryptShareManifest`):**
   - Dẫn xuất `shareEncKey` (`"zkv1/share/enc"`), `shareAuthKey` (`"zkv1/share/auth"`) và `shareId` tách miền hoàn toàn với kho gốc, niêm phong gói `0x06` (`shares/<shareId>.zks`) cho cả tệp đơn lẫn nhánh thư mục (`buildFolderShareSubtree` loại bỏ `version`/`versions[]` khỏi gói chia sẻ).
   - `folderShares` trong Drive Manifest (`0x05`) lưu tham chiếu `{ shareId, folderId, shareKey }` để đồng bộ tự động qua `PUT /api/share`.

---

## 2. `src/diff.js`, `src/search.js`, `src/zip.js` & `src/s3.js`

- **`src/diff.js` (`diffLines`, `diffLineTokens`, `splitLines`, `tokenizeLine`):**
  - Cắt tiền tố/hậu tố giống nhau, chạy **LCS Dynamic Programming** (`Int32Array`) hoặc **Myers $O((N+M)D)$** cho phần lõi lớn, kèm **Inline Token Diff** Unicode tiếng Việt và dựng bảng Side-by-Side.
- **`src/search.js` (`normalizeVietnamese`, `damerauLevenshtein`, `matchSubsequence`, `searchDriveNodes`, `rankRecentlyOpened`):**
  - Tìm kiếm mờ tiếng Việt (bỏ dấu NFD, ánh xạ highlight về chuỗi gốc, chịu lỗi gõ sai Damerau–Levenshtein, Subsequence fuzzy, lọc theo loại) và xếp hạng đề xuất **Mở gần đây** theo công thức **Exponential Time-Decay Frecency**.
- **`src/zip.js` (`createStreamingZipWriter`, `collectFolderEntries`, `crc32Update`):**
  - Đóng gói cả cây thư mục thành `.zip` chuẩn (STORE + UTF-8 + Data Descriptor + ZIP64 khi ≥ 4 GB) ngay trên luồng ghi ra đĩa `WritableStream`, không giữ toàn bộ tệp ZIP trong RAM.
- **`src/s3.js`:**
  - Client S3 thuần Node.js tự cài đặt chuẩn ký **AWS4-HMAC-SHA256** (không phụ thuộc SDK ngoài), tương thích Docker MinIO, `minio.exe` và Cloudflare R2.

---

## 3. `src/server.js`

- **5 bảng SQLite:** `secrets` (TTL tuỳ chỉnh, mặc định `0` = không tự huỷ), `vault_meta` (`manifest_version`), `secret_chunks` (quản lý các mảnh `.part`), `shares` (quản lý các liên kết chia sẻ `file` / `folder`) và `share_blobs` (ánh xạ các `blob_id` nằm trong thư mục chia sẻ).
- **`validateDriveManifestRequest(req, id, body)`:** Đòi hỏi mọi bản đồ kho gửi lên đều có byte đầu `0x05` kèm header `X-ZKV-Blob-Ids`, và kiểm tra từng `blobId` có đủ các mảnh liên tục `0..N-1`.
- **`handleUpdateShare(req, res)` (`PUT /api/share`):** Cho phép chủ kho cập nhật gói `0x06` khi thư mục đang chia sẻ thay đổi, giữ nguyên đường dẫn `#s=...`.
- **`syncAndPurgeVaultBlobs(secretId, keepBlobIds, expiresAt)`:** Xoá sạch khỏi SQLite + S3 mọi khối `.part` của các tệp vừa bị gỡ, thu hồi liên kết chia sẻ tệp đơn trỏ tới `blobId` đó và gỡ `share_blobs` tương ứng trên liên kết thư mục.
- **`ensureMinioReady(s3Client)`:** Kiểm tra kết nối S3 trước; tự động bỏ qua `docker compose up -d` khi `AUTO_START_MINIO=0` hoặc khi `S3_ENDPOINT` là máy chủ từ xa (như Cloudflare R2).
- **`sweepExpired()`:** Chạy mỗi 10 phút dọn kho hết hạn, liên kết chia sẻ hết hạn và khối `.part` mồ côi quá 24 giờ.

---

## 4. `public/app.js`

1. **Khởi tạo, Mở kho & Hẹn giờ tự huỷ (`createNewVault`, `openVaultByKey`, `PATCH /api/secret/expiry`):**
   - Bấm **Tạo kho mới** sinh ngay `rootKey` 32 byte, đẩy Manifest `0x05` lên server (mặc định Không tự huỷ) và mở thẳng vào không gian Drive.
   - Dán key `ZKV1-…` vào ô `#keyIn` tự động giải mã mở kho sau 250 ms debounce; nút **Đóng kho** xoá sạch khoá khỏi RAM.
2. **Giao diện Block/Danh sách, Tìm kiếm mờ & Mở gần đây (`renderDriveWorkspace`, `renderRecentSection`, `flushRecentAccessToManifest`):**
   - Mặc định hiển thị thư mục và tệp dưới dạng các Block/Card kiểu Google Drive (`is-grid-view`), hỗ trợ chuyển nhanh sang dạng Danh sách (`is-list-view`), thanh chip lọc theo loại (`folder`, `text`, `image`, `pdf`, `other`), phím tắt `/` để tìm kiếm mờ và tô highlight `<mark class="search-hit">` an toàn qua `textContent`.
   - Khu vực **Đề xuất mở gần đây (`#recentSection`)** xếp hạng bằng `ZKSearch.rankRecentlyOpened()` và lưu bền vững vào `recentAccess[]` trong Drive Manifest `0x05` (gắn ké trong `commitDriveNodes`, đồng bộ ngầm 10 giây hoặc flush ngay khi bấm **Đóng kho** — 0 byte `localStorage`).
3. **Trình tạo / xem / sửa tệp `.txt` & Lịch sử phiên bản / Diff (`openTextFileInEditor`, `openVersionModal`, `runVersionDiff`, `uploadNewVersionForFile`, `restoreVersionForFile`, `deleteVersionForFile`):**
   - Mỗi lần sửa tệp văn bản hoặc tải lên phiên bản mới đều tự động giữ lại bản cũ trong `versions[]` (tối đa 10 bản/tệp).
   - Hộp thoại **Lịch sử phiên bản (`#versionModal`)** cho phép tải về từng bản, khôi phục về bản cũ không mất lịch sử, xoá từng bản (server tự dọn khối `.part`) và xem bảng **Side-by-Side Diff** bằng `ZKDiff.diffLines()` an toàn XSS.
4. **Xem trước an toàn ảnh & PDF (`openFilePreview`, `verifyDecryptedPreviewMime`, `closeFilePreview`):**
   - Hỗ trợ ảnh `≤ 25 MB` (zoom/xoay bằng CSS class không vi phạm CSP) và PDF `≤ 50 MB` trong `<iframe>`.
   - Kiểm chứng **magic bytes** đầu tệp sau giải mã để chặn tệp HTML/JS giả mạo `.pdf`/`.png`, và tự động gọi `URL.revokeObjectURL()` khi đóng modal.
5. **Chia sẻ Tệp & Thư mục đồng bộ (`openShareModal`, `syncAffectedFolderShares`, `openSharedLinkFromHash`):**
   - Sinh `shareKey` ngẫu nhiên đưa vào URL fragment `#s=...`, đẩy gói `0x06` lên server, quản lý & thu hồi liên kết ngay trong hộp thoại.
   - Khi thư mục đang chia sẻ có thay đổi, `commitDriveNodes` tự động đồng bộ lại gói `0x06` qua `PUT /api/share`.
   - Trang `#s=...` hỗ trợ cả xem tệp đơn lẫn duyệt cây thư mục chỉ đọc (Breadcrumb, tìm kiếm, xem trước, tải từng tệp và tải cả thư mục `.zip`).
6. **Tải lên & Tải xuống tệp lớn / thư mục `.zip` không tràn RAM (`uploadBlobBytesInChunks`, `downloadChunkedFileToWritable`, `streamFolderToZipWritable`, `openDiskSaveHandle`):**
   - Chiều tải lên: cắt từng lát `4 MB` bằng `file.slice()` qua 3 worker song song.
   - Chiều tải xuống tệp & thư mục `.zip`: mở hộp thoại lưu qua **File System Access API (`window.showSaveFilePicker`)**, tải & giải mã song song từng lô 4 khối (≤ 16 MB), ghi tuần tự từng khối thẳng ra ổ cứng (`writable.abort()` nếu phát hiện lỗi giải mã hoặc sai kích thước).
