# 01 — Kiến trúc ZK-Vault Drive

## Bức tranh tổng quan

```
┌──────────────────────────────────┐        ┌─────────────────────────────────────────┐
│  TRÌNH DUYỆT (CLIENT)            │        │  SERVER (Node.js)                       │
│                                  │  HTTPS │                                         │
│  public/index.html               │◄──────►│  src/server.js                          │
│  public/app.js                   │        │  ├─ POST/GET/PUT/DELETE /api/secret     │
│  src/crypto.js  ─────────────────┤        │  ├─ PATCH   /api/secret/expiry          │
│  src/keycode.js                  │        │  ├─ PUT/GET /api/secret/chunk(s)        │
│  src/zip.js                      │        │  ├─ POST/GET/PUT/DELETE /api/share(s) │
│  src/diff.js                     │        │  ├─ GET     /api/share/chunk            │
│  src/search.js                   │        │  ├─ POST/GET/DELETE /api/drop*          │
│  • Giải mã cây thư mục (0x05)    │        │  └─ GET     /api/health                 │
│  • Giao diện Block & Lịch sử     │        │                                         │
│  • So sánh LCS/Myers & Tìm mờ    │        │  SQLite (data/vault.db — chỉ metadata): │
│  • Đề xuất Mở gần đây (Frecency) │        │   ├─ secrets (id, created_at, expires)  │
│  • Tạo / xem / sửa tệp .txt      │        │   ├─ vault_meta (manifest_version)      │
│  • Xem trước an toàn ảnh & PDF   │        │   ├─ secret_chunks (chỉ số, committed)  │
│  • Chia sẻ tệp & thư mục (#s=…)  │        │   ├─ shares / share_blobs               │
│  • Hòm nhận tệp một chiều (#d=…) │        │   └─ drops / drop_items / drop_blobs    │
│  • Tự đồng bộ thư mục chia sẻ    │        │                                         │
│  • Quản lý chia sẻ & Thùng rác   │        │  S3 / MinIO (src/s3.js — phẳng 100%):   │
│  • Chọn nhiều & Tải .zip gộp     │        │   ├─ <id>.zkv (Drive Manifest 0x05)     │
│  • Cắt tệp 4 MB & tải .zip       │        │   ├─ <id>/<blobId>/<i>.part (khối 4 MB) │
│  • Tệp ≤ 2 GB · Kho ≤ 5 GB       │        │   ├─ shares/<shareId>.zks (Share 0x06)  │
└──────────────────────────────────┘        │   └─ drops/<dropId>.* (0x08 & 0x07)     │
                                            └─────────────────────────────────────────┘
```

---

## Nguyên lý cốt lõi: Cây thư mục ở Client — Lưu trữ phẳng trên S3

Hệ thống tuyệt đối **không tạo thư mục vật lý** trên server hay trên S3/MinIO, mà chia toàn bộ dữ liệu thành **3 loại gói nhị phân chuẩn**:

1. **Bản đồ Kho (`<id>.zkv` — byte đầu `0x05`):** Gói JSON nhỏ (vài KB) được mã hoá bằng `encKey`, chứa danh sách mọi thư mục và tệp tin liên kết qua `parentId`, khoá riêng `(fileKey, blobId, noncePrefix)` của từng tệp, lịch sử các phiên bản cũ `versions[]` (tối đa `10` bản/tệp), danh sách liên kết thư mục `folderShares[]` và lịch sử mở gần đây `recentAccess[]` (tối đa `20` mục Frecency).
2. **Khối dữ liệu (`<id>/<blobId>/<i>.part` — byte đầu `0x04`):** Mỗi tệp (từ tệp `.txt` vài chục byte đến tệp video `2 GB`) và mỗi phiên bản lịch sử của nó đều được cắt thành lát cắt `≤ 4 MB` và mã hoá bằng `fileKey` riêng biệt, lưu phẳng ngang hàng nhau trên S3.
3. **Bản đồ Chia sẻ (`shares/<shareId>.zks` — byte đầu `0x06`):** Gói nhỏ được mã hoá bằng `shareEncKey` dẫn xuất từ `shareKey` (nằm trong URL fragment `#s=...`), hỗ trợ cả `kind: "file"` (1 tệp) và `kind: "folder"` (cây thư mục con + các tệp bên trong) ở chế độ chỉ đọc (`ro`), hoàn toàn cách ly với `encKey` và các phần khác ngoài nhánh chia sẻ. Riêng thư mục chia sẻ còn tự động lưu `folderShares` bên trong `<id>.zkv` để trình duyệt chủ kho tự đồng bộ `PUT /api/share` mỗi khi thư mục thay đổi.

```
GÓC NHÌN NGƯỜI DÙNG (sau khi giải mã <id>.zkv tại trình duyệt)
  🏠 Kho gốc (root)
   ├── 📁 Công việc (id: f_work, parentId: root)
   │    └── 📁 Dự án 2026 (id: f_2026, parentId: f_work)
   │         ├── 📝 ke-hoach.txt        ──► trỏ tới blob_a1 + fileKey_1
   │         └── 📕 hop-dong.pdf        ──► trỏ tới blob_b2 + fileKey_2
   └── 🎬 video-demo.mp4 (9 MB, 3 khối) ──► trỏ tới blob_c3 + fileKey_3

GÓC NHÌN MINIO / CLOUDFLARE R2 (phẳng hoàn toàn, mù cấu trúc)
  bucket zk-vault/
   ├── 110ceb4b…zkv                     (Bản đồ kho 0x05 đã mã hoá bằng encKey)
   ├── 110ceb4b…/blob_a1/0.part         (Khối mã hoá bằng fileKey_1)
   ├── 110ceb4b…/blob_b2/0.part         (Khối mã hoá bằng fileKey_2)
   ├── 110ceb4b…/blob_c3/0.part..2.part (3 khối 4 MB mã hoá bằng fileKey_3)
   └── shares/9f8e7d6c….zks             (Gói chia sẻ chỉ đọc 0x06 cho riêng blob_b2)
```

### 5 lợi ích trực tiếp:
1. **Ẩn kín 100% cấu trúc kho:** Server không biết kho có bao nhiêu thư mục, lồng sâu mấy tầng, hay khối `.part` nào nằm trong thư mục nào.
2. **Mở kho tức thì (< 10 ms):** Dán key `ZKV1-…` chỉ tải mỗi `<id>.zkv` vài KB là hiện toàn bộ cây thư mục. Bấm xem hoặc tải tệp nào mới tải đúng các khối `.part` của tệp đó.
3. **Đổi tên / Di chuyển tức thì (0 ms):** Chuyển cả nhánh thư mục hàng GB chỉ cần cập nhật `parentId` trong JSON rồi mã hoá lại `<id>.zkv` — **0 byte** dữ liệu `.part` trên S3 phải sao chép.
4. **Chia sẻ riêng lẻ 1 tệp không lộ kho gốc:** Nhờ mỗi tệp có sẵn `(blobId, fileKey, noncePrefix)` độc lập, chia sẻ chỉ đọc không cần giải mã hay mã hoá lại tệp gốc, và thu hồi ngay khi chủ kho bấm xoá liên kết.
5. **Tải tệp lớn không tràn RAM:** Trình duyệt dùng File System Access API (`showSaveFilePicker`) tải từng lô 4 khối, giải mã và ghi tuần tự thẳng ra ổ cứng rồi giải phóng RAM ngay lập tức.

---

## Khóa phiên bản (Optimistic Locking — `409`) & Tự huỷ linh hoạt

- **Optimistic Locking:** Bảng `vault_meta` lưu `manifest_version` (`1, 2, 3…`). Khi lưu (`PUT /api/secret`), trình duyệt gửi kèm `X-ZKV-If-Version`; nếu thiết bị khác đã lưu bản mới hơn, server trả `409 VERSION_CONFLICT` để chống ghi đè mất tệp.
- **Thời gian tự huỷ (TTL):** Mặc định kho mới **không tự huỷ** (`expires_at = 0`), người dùng có thể bật hẹn giờ tự huỷ (từ 1 phút đến 10 năm) khi tạo kho hoặc thay đổi bất cứ lúc nào qua `PATCH /api/secret/expiry`. Liên kết chia sẻ `#s=...` cũng có TTL độc lập (nhưng không vượt quá hạn kho gốc).

---

## Dọn rác tự động 2 tầng (Garbage Collection)

1. **Dọn rác chọn lọc ngay khi sửa/xoá (`syncAndPurgeVaultBlobs`):** Mỗi lần cập nhật kho, trình duyệt gửi danh sách `X-ZKV-Blob-Ids` gồm tất cả `blobId` hiện tại lẫn `blobId` của các phiên bản lịch sử (`versions[]`) còn giữ lại. Server gia hạn TTL cho các khối này, đồng thời xoá sạch khỏi SQLite + S3 mọi khối `.part` của tệp hoặc phiên bản lịch sử vừa bị gỡ (hay vượt quá giới hạn 10 bản cũ), và **tự động thu hồi mọi liên kết chia sẻ (`shares`)** trỏ tới `blobId` vừa bị xoá.
2. **Dọn khối mồ côi & hết hạn TTL (`sweepExpired`):** Chạy nền mỗi 10 phút để dọn các kho quá hạn, liên kết chia sẻ hết hạn, và các khối `.part` mồ côi bị tải dở dang sau 24 giờ.

---

## Triển khai linh hoạt (Có hoặc Không cần Docker Desktop)

Client `src/s3.js` dùng chuẩn ký **AWS Signature v4** nên có thể nối tới 3 loại backend S3 mà không sửa một dòng code nào:
1. **Docker Desktop (mặc định):** `node src/server.js` tự chạy `docker compose up -d` bật MinIO cục bộ tại `127.0.0.1:9000`.
2. **`minio.exe` đơn lẻ (Windows, không cần Docker):** Chạy `minio.exe server .\data\minio --console-address ":9001"` rồi chạy `AUTO_START_MINIO=0 node src/server.js`.
3. **Cloudflare R2 / S3 Cloud (không cần Docker):** Cấu hình `AUTO_START_MINIO=0`, `S3_ENDPOINT`, `S3_BUCKET`, `S3_REGION=auto`, `S3_ACCESS_KEY`, `S3_SECRET_KEY` rồi chạy `node src/server.js`.
