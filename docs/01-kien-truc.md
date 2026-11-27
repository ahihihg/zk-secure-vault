# 01 — Kiến trúc ZK-Vault Drive

## Bức tranh tổng quan

```
┌──────────────────────────────────┐        ┌─────────────────────────────────────────┐
│  TRÌNH DUYỆT (CLIENT)            │        │  SERVER (Node.js)                       │
│                                  │  HTTPS │                                         │
│  public/index.html               │◄──────►│  src/server.js                          │
│  public/app.js                   │        │  ├─ POST/GET/PUT/DELETE /api/secret     │
│  src/crypto.js  ─────────────────┤        │  ├─ PUT/GET /api/secret/chunk           │
│  src/keycode.js                  │        │  ├─ GET     /api/secret/chunks          │
│                                  │        │  └─ GET     /api/health                 │
│  • Giải mã cây thư mục (0x05)    │        │                                         │
│  • Điều hướng kho con nhiều cấp  │        │  SQLite (data/vault.db — chỉ metadata): │
│  • Tạo / xem / sửa tệp .txt      │        │   ├─ secrets (id, created_at, expires)  │
│  • Cắt tệp 4 MB (file.slice)     │        │   ├─ vault_meta (manifest_version)      │
│  • Đổi tên / di chuyển / tìm     │        │   └─ secret_chunks (chỉ số & kích thước)│
│  • Tệp ≤ 2 GB · Kho ≤ 5 GB       │        │                                         │
└──────────────────────────────────┘        │  MinIO S3 (src/s3.js — lưu phẳng 100%): │
                                            │   ├─ <id>.zkv (Bản đồ cây thư mục 0x05) │
                                            │   └─ <id>/<blobId>/<i>.part (khối 4 MB) │
                                            └─────────────────────────────────────────┘
```

---

## Nguyên lý cốt lõi: Cây thư mục ở Client — Lưu trữ phẳng trên MinIO

Hệ thống tuyệt đối **không tạo thư mục vật lý** trên server hay trên MinIO S3, mà chia toàn bộ dữ liệu của kho thành **đúng 2 loại gói nhị phân chuẩn**:

1. **Bản đồ Kho (`<id>.zkv` — byte đầu `0x05`):** Một gói JSON nhỏ (chỉ vài KB) được mã hoá bằng `encKey`, chứa danh sách mọi thư mục và tệp tin liên kết với nhau qua `parentId`, kèm khoá riêng `(fileKey, blobId, noncePrefix)` của từng tệp.
2. **Khối dữ liệu (`<id>/<blobId>/<i>.part` — byte đầu `0x04`):** Mỗi tệp (dù là tệp `.txt` vài chục byte soạn trực tiếp trên web hay tệp video `2 GB`) đều được cắt thành các lát cắt `≤ 4 MB` và mã hoá bằng `fileKey` riêng của tệp đó, lưu phẳng ngang hàng nhau trên MinIO.

```
GÓC NHÌN NGƯỜI DÙNG (sau khi giải mã <id>.zkv tại trình duyệt)
  🏠 Kho gốc (root)
   ├── 📁 Công việc (id: f_work, parentId: root)
   │    └── 📁 Dự án 2026 (id: f_2026, parentId: f_work)
   │         ├── 📝 ke-hoach.txt        ──► trỏ tới blob_a1 + fileKey_1
   │         └── 📕 hop-dong.pdf        ──► trỏ tới blob_b2 + fileKey_2
   └── 🎬 video-demo.mp4 (9 MB, 3 khối) ──► trỏ tới blob_c3 + fileKey_3

GÓC NHÌN MINIO S3 & SERVER (phẳng hoàn toàn, mù cấu trúc)
  bucket zk-vault/
   ├── 110ceb4b…zkv                     (Bản đồ kho đã mã hoá bằng encKey)
   ├── 110ceb4b…/blob_a1/0.part         (Khối mã hoá bằng fileKey_1)
   ├── 110ceb4b…/blob_b2/0.part         (Khối mã hoá bằng fileKey_2)
   ├── 110ceb4b…/blob_c3/0.part         (Khối 0 của video, 4 MB)
   ├── 110ceb4b…/blob_c3/1.part         (Khối 1 của video, 4 MB)
   └── 110ceb4b…/blob_c3/2.part         (Khối cuối của video, 1 MB)
```

### 4 lợi ích trực tiếp:
1. **Ẩn kín 100% cấu trúc kho:** Server không biết kho có bao nhiêu thư mục, lồng sâu mấy tầng, hay khối `.part` nào nằm trong thư mục nào.
2. **Mở kho tức thì (< 10 ms):** Khi dán key `ZKV1-…`, trình duyệt chỉ tải mỗi `<id>.zkv` vài KB là hiện xong toàn bộ cây thư mục. Bấm xem/tải tệp nào mới tải đúng các khối `.part` của tệp đó.
3. **Đổi tên / Di chuyển tức thì (0 ms):** Đổi tên hoặc chuyển cả một nhánh thư mục nặng hàng GB sang thư mục khác chỉ cần sửa trường `name` hoặc `parentId` trong JSON rồi mã hoá lại `<id>.zkv` — **0 byte** tệp trên MinIO phải sao chép.
4. **Một cơ chế thống nhất cho mọi loại dữ liệu:** Kể cả tính năng **📝 Tạo / Xem / Sửa tệp `.txt`** ngay trên trình duyệt cũng lưu thành một tệp `.txt` thực thụ có `fileKey` + `blobId` riêng nằm đúng trong thư mục đang mở, loại bỏ hoàn toàn kiểu lưu văn bản 200 từ rời rạc ở các bản prototype cũ.

---

## Khóa phiên bản chống xung đột (Optimistic Locking — `409`)

Vì 1 key `ZKV1-…` có thể được mở đồng thời trên nhiều tab hoặc nhiều máy:
- Bảng `vault_meta` trong SQLite lưu `manifest_version` (`1, 2, 3…`).
- Khi mở kho (`GET /api/secret`), server trả header `X-ZKV-Version`.
- Khi lưu thay đổi (`PUT /api/secret`), trình duyệt gửi kèm `X-ZKV-If-Version`. Nếu thiết bị khác đã lưu bản mới hơn trước đó, server trả **`409 VERSION_CONFLICT`**, giữ nguyên an toàn mọi tệp mới trên MinIO và nhắc người dùng bấm **↻ Làm mới**.

---

## Dọn rác tự động 2 tầng (Garbage Collection)

1. **Dọn rác chọn lọc ngay khi sửa/xoá (`syncAndPurgeVaultBlobs`):** Mỗi lần cập nhật kho, trình duyệt gửi danh sách `X-ZKV-Blob-Ids` còn đang sử dụng. Server đối chiếu với bảng `secret_chunks` và **xoá sạch ngay khỏi SQLite + MinIO mọi khối `.part` của những tệp vừa bị xoá** (hoặc bị ghi đè khi sửa tệp `.txt`).
2. **Dọn khối mồ côi & hết hạn TTL (`sweepExpired`):** Chạy nền mỗi 10 phút để dọn các kho quá hạn 7 ngày không sửa đổi, đồng thời quét riêng bảng `secret_chunks` để dọn sạch các khối `.part` bị tải dở dang khi người dùng tắt tab giữa chừng.
