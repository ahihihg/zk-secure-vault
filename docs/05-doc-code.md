# 05 — Hướng dẫn Đọc code

Tài liệu này giúp bạn đi qua từng file mã nguồn theo thứ tự dễ hiểu nhất để nắm rõ cách hệ thống vận hành.

## Bản đồ các file mã nguồn

```
src/crypto.js     ~1184 dòng  Lõi mật mã: HKDF, AES-256-GCM, chia khối STREAM AEAD (v3/v4) & cây thư mục Drive (v5)
src/keycode.js      178 dòng  Mã hoá / giải mã chuỗi key ZKV1-… (Base64URL, 43 ký tự)
src/s3.js           185 dòng  Client MinIO S3 thuần Node.js (ký chuẩn AWS Signature v4)
src/server.js     ~1015 dòng  HTTP API + 3 bảng SQLite + quản lý đa blob, khoá phiên bản & dọn rác
public/app.js     ~1712 dòng  Giao diện Staging Drive (Cột 1) & Live Drive Explorer (Cột 2)
public/index.html   174 dòng  Cấu trúc HTML hai cột + thanh đường dẫn Breadcrumb + thanh tiến trình
public/style.css    695 dòng  Giao diện trình quản lý tệp/thư mục tối giản, tuân thủ chặt CSP
```

---

## 1. `src/crypto.js` — Tầng mật mã & Kiểm chứng cây thư mục

Đọc theo 3 cụm hàm từ trên xuống dưới:

1. **Dẫn xuất khoá (`deriveKeys`) & Gói cơ sở (`encryptText` / `encryptPayload`)**:
   - Từ 32 byte gốc `K`, tách hai nhánh độc lập `encKey` (`"zkv1/enc"`) và `authKey` (`"zkv1/auth"`), sau đó băm `authKey` ra `id` 32 ký tự hex.
2. **Chia khối tệp lớn (`createFileCipher`, `encryptChunk`, `decryptChunk`)**:
   - Mỗi tệp có bộ `(fileKey, blobId, noncePrefix)` riêng.
   - `buildChunkIvAndAad()` ghép `IV = noncePrefix (8B) ‖ index (4B)` và `AAD = 0x04 ‖ blobId ‖ index ‖ isLast`, đảm bảo không khối nào bị tráo vị trí hay cắt bớt.
3. **Cây thư mục mã hoá (`VERSION_DRIVE = 0x05`)**:
   - `sanitizeNodeName()`: lọc sạch tên tệp/thư mục, cấm ký tự đường dẫn `/`, `\`, `..`.
   - `validateDriveNodes(nodes)`: kiểm tra mọi `parentId` đều hợp lệ và chạy vòng lặp kiểm tra tổ tiên để chặn đứng chu trình (`CYCLE_DETECTED`).
   - `collectSubtreeIds(nodes, targetId)`: duyệt DFS gom toàn bộ con/cháu của một thư mục khi cần xoá đệ quy hoặc kiểm tra di chuyển hợp lệ.
   - `encryptDriveManifest()` & `decryptDriveManifest()`: đóng gói và mở gói toàn bộ cây thư mục dưới byte phiên bản `0x05`.

---

## 2. `src/server.js` — Tầng lưu trữ Hybrid, Phiên bản & Dọn rác

Những điểm đáng chú ý nhất trong `src/server.js`:

- **Ba bảng SQLite tách biệt rõ trách nhiệm:**
  - `secrets`: giữ nguyên đúng 3 cột `(id, created_at, expires_at)` để tương thích ngược tuyệt đối.
  - `vault_meta`: giữ `(secret_id, manifest_version, updated_at)` để mỗi lần `PUT /api/secret` đều tăng `manifest_version` và chặn xung đột `409 VERSION_CONFLICT` khi header `X-ZKV-If-Version` bị cũ.
  - `secret_chunks`: lưu chỉ số và dung lượng từng khối `.part`.
- **`validateManifestBlobs(req, id, body)`**:
  - Hỗ trợ cả gói đơn (`v1`/`v2`), gói 1 tệp chia khối (`v3` qua `X-ZKV-Blob-Id`) và gói Kho đa tệp (`v5` qua `X-ZKV-Blob-Ids`).
  - Với mọi `blobId` có trong kho, kiểm tra SQL `COUNT(*)`, `MIN(chunk_index) = 0`, `MAX(chunk_index) = COUNT - 1` để chắc chắn không tệp nào bị thiếu khối ở giữa.
- **`syncAndPurgeVaultBlobs(secretId, keepBlobIds, expiresAt)`**:
  - Đây là hàm **Garbage Collection chọn lọc**: những `blobId` nào còn mặt trong Manifest mới thì được gia hạn TTL; những `blobId` nào vừa bị người dùng xoá khỏi cây thư mục sẽ lập tức bị xoá khỏi cả `secret_chunks` lẫn bucket MinIO!

---

## 3. `public/app.js` — Trình quản lý Kho trên Trình duyệt

Giao diện gồm hai khu vực phối hợp nhịp nhàng:

1. **Cột 1 — Staging Drive (`stageNodes`, `renderStageDrive`, `createVaultFromStage`)**:
   - Cho phép người dùng dựng trước cây thư mục, kéo-thả nhiều tệp, hoặc chọn **Thêm thư mục** từ máy tính (`ensureRelativeFolderPath` tự đọc `file.webkitRelativePath` để tạo lại đúng cấu trúc thư mục con!).
   - Hoặc bấm **Tạo kho trống** (`createVaultFromStage(true)`) để sinh ngay một kho rỗng `0x05` chỉ trong 1 cú click.
2. **Cột 2 — Live Drive Explorer (`driveNodes`, `renderLiveDrive`, `commitDriveChanges`)**:
   - Mở kho từ key `ZKV1-…`, đọc `X-ZKV-Version` lưu vào `activeManifestVersion`.
   - Hỗ trợ đầy đủ thao tác như Google Drive ngay trên kho đang mở:
     - Điều hướng nhiều cấp qua `renderBreadcrumbDOM()`.
     - Tìm kiếm tức thì toàn kho (`#driveSearch`) kèm hiển thị đường dẫn vị trí `📍 Kho gốc / …`.
     - Tạo thư mục con (`mkdir`), Đổi tên (`rename`), Di chuyển sang nhánh thư mục khác (`move` qua `<select>` đã lọc bỏ cây con bằng `collectSubtreeIds`), và Xoá đệ quy (`deleteDriveNode`).
     - Tải thêm nhiều tệp / cả thư mục thẳng vào thư mục đang đứng (`uploadFilesIntoLiveDrive`).
   - **Tự động nâng cấp dữ liệu cũ:** Nếu bạn dán một key cũ (`v1`, `v2` hay `v3`), trang vẫn hiển thị bình thường; ngay khi bạn tạo thêm thư mục hay tải thêm tệp vào kho đó, `ensureLegacyV2MigratedToNodes()` và `commitDriveChanges()` sẽ tự động nâng cấp kho lên chuẩn `v5` mà vẫn giữ nguyên chiếc key cũ!
