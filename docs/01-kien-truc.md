# 01 — Kiến trúc (1 Key = 1 Kho lưu trữ đa tệp & đa thư mục)

## Bức tranh tổng quan

```
┌─────────────────────────────────┐        ┌─────────────────────────────────────────┐
│  TRÌNH DUYỆT (CLIENT)           │        │  SERVER (Node.js)                       │
│                                 │  HTTPS │                                         │
│  public/index.html              │◄──────►│  src/server.js                          │
│  public/app.js                  │        │  ├─ POST/GET/PUT/DELETE /api/secret     │
│  src/crypto.js  ────────────────┤        │  ├─ PUT/GET /api/secret/chunk           │
│  src/keycode.js                 │        │  ├─ GET     /api/secret/chunks          │
│                                 │        │  └─ GET     /api/health                 │
│  • Giải mã cây thư mục (v5)     │        │                                         │
│  • Điều hướng kho con nhiều cấp │        │  SQLite (data/vault.db — chỉ metadata): │
│  • Cắt tệp 4 MB (file.slice)    │        │   ├─ secrets (id, created_at, expires)  │
│  • Đổi tên / di chuyển / tìm    │        │   ├─ vault_meta (manifest_version)      │
│  • Tệp ≤ 2 GB · Kho ≤ 5 GB      │        │   └─ secret_chunks (chỉ số & kích thước)│
└─────────────────────────────────┘        │                                         │
                                           │  MinIO S3 (src/s3.js — lưu phẳng 100%): │
                                           │   ├─ <id>.zkv (Bản đồ cây thư mục v5)   │
                                           │   └─ <id>/<blobId>/<i>.part (khối 4 MB) │
                                           └─────────────────────────────────────────┘
```

---

## Nguyên lý cốt lõi: Cây thư mục ở Client — Lưu trữ phẳng trên MinIO

Khi thiết kế tính năng **"1 key mở 1 kho chứa nhiều file và nhiều kho nhỏ lồng nhau"**, sai lầm phổ biến là tạo thư mục thật trên server/MinIO. Nếu làm vậy, server sẽ biết ngay cấu trúc cây thư mục của người dùng, và mỗi lần đổi tên hay di chuyển một thư mục nặng 2 GB sẽ phải copy lại hàng trăm file trên S3.

`ZK-Vault` giải quyết triệt để bằng cách **tách rời hoàn toàn tầng logic và tầng vật lý**:

```
GÓC NHÌN NGƯỜI DÙNG (sau khi giải mã <id>.zkv tại trình duyệt)
  🏠 Kho gốc (root)
   ├── 📁 Công việc (id: f_work, parentId: root)
   │    └── 📁 Dự án 2026 (id: f_2026, parentId: f_work)
   │         ├── 📕 hop-dong.pdf   ──► trỏ tới blob_a1 + fileKey_1
   │         └── 📄 ngan-sach.xlsx ──► trỏ tới blob_b2 + fileKey_2
   └── 🖼️ anh-ky-niem.jpg          ──► trỏ tới blob_c3 + fileKey_3

GÓC NHÌN MINIO S3 & SERVER (phẳng hoàn toàn, mù cấu trúc)
  bucket zk-vault/
   ├── 110ceb4b…zkv                     (chỉ ~1 KB: bản đồ kho đã mã hoá bằng encKey)
   ├── 110ceb4b…/blob_a1/0.part         (khối 4 MB mã hoá bằng fileKey_1)
   ├── 110ceb4b…/blob_b2/0.part         (khối 4 MB mã hoá bằng fileKey_2)
   └── 110ceb4b…/blob_c3/0.part         (khối 4 MB mã hoá bằng fileKey_3)
```

### 4 lợi ích lớn của kiến trúc này:
1. **Bảo mật cấu trúc 100%:** Server không biết kho có bao nhiêu thư mục, lồng sâu mấy chục tầng, hay hai tệp nào nằm chung thư mục với nhau.
2. **Mở kho tức thì (< 10 ms):** Khi dán key `ZKV1-…`, trình duyệt chỉ tải mỗi file bản đồ `<id>.zkv` (vài KB) là vẽ xong toàn bộ cây thư mục. Người dùng bấm tải tệp nào mới tải các khối `.part` của đúng tệp đó.
3. **Đổi tên / Di chuyển thư mục trong chớp mắt:** Đổi tên hoặc kéo cả một nhánh thư mục 3 GB sang thư mục khác chỉ là sửa trường `name` hoặc `parentId` trong JSON rồi mã hoá lại `<id>.zkv` — **0 byte** dữ liệu `.part` trên MinIO phải di chuyển!
4. **Mỗi tệp một khoá riêng (`fileKey`):** Hỏng hoặc xoá một tệp không ảnh hưởng các tệp khác, và dễ dàng mở rộng tính năng chia sẻ lẻ 1 tệp về sau.

---

## Các luồng hoạt động chính

### 1. Tạo kho mới (Cột 1 — Staging Drive hoặc Tạo kho trống)
- Người dùng có thể:
  - Tạo sẵn cây thư mục con, kéo-thả nhiều tệp, hoặc chọn **Thêm cả thư mục** từ máy tính (giữ nguyên cấu trúc thư mục con nhờ `webkitRelativePath`), rồi bấm **Mã hoá & lưu**.
  - Hoặc bấm **Tạo kho trống** chỉ với 1 click để nhận ngay key `ZKV1-…`, sau đó mở sang Cột 2 và làm việc trực tiếp như Google Drive.
- Với mỗi tệp, trình duyệt cắt lát `4 MB` bằng `file.slice()`, mã hoá từng khối đẩy lên `PUT /api/secret/chunk`, rồi đóng gói toàn bộ cây thư mục vào gói **Drive Manifest v5 (`0x05`)** gửi lên `POST /api/secret` kèm header `X-ZKV-Blob-Ids`.

### 2. Mở & Quản lý kho trực tiếp bằng Key (Cột 2 — Live Drive Explorer)
Sau khi dán key `ZKV1-…`:
- **Điều hướng nhiều tầng:** Bấm vào thư mục để đi sâu vào kho con, bấm thanh đường dẫn **Breadcrumb** (`🏠 Kho gốc › 📁 Công việc › 📁 Dự án 2026`) để quay ra bất kỳ cấp cha nào.
- **Tìm kiếm phía client:** Gõ từ khoá vào ô tìm kiếm sẽ lọc ngay mọi tệp/thư mục khớp tên trên toàn kho kèm đường dẫn vị trí của chúng (server không hề biết bạn đang tìm từ gì).
- **Thêm tệp / Thêm thư mục mới:** Đẩy các khối 4 MB của tệp mới lên MinIO, thêm node mới vào mảng `nodes`, rồi gửi `PUT /api/secret` cập nhật bản đồ kho.
- **Đổi tên / Di chuyển:** Sửa `name` hoặc `parentId` (tự động chặn chuyển thư mục cha vào chính thư mục con của nó để tránh vòng lặp) rồi cập nhật bản đồ kho.
- **Xoá tệp hoặc xoá cả nhánh thư mục:** Thu thập đệ quy toàn bộ tệp con/cháu nằm trong thư mục bị xoá, loại khỏi Manifest và gửi danh sách `X-ZKV-Blob-Ids` còn lại lên server → **Server tự động xoá sạch đúng các khối `.part` của những tệp vừa bị gỡ trên MinIO**, giữ nguyên các tệp còn lại!

---

## Chống xung đột khi mở cùng 1 Key ở nhiều nơi (Optimistic Locking)

Vì mô hình không tài khoản cho phép 2 tab hoặc 2 người cùng mở chung 1 key `ZKV1-…`, nếu cả hai cùng thêm tệp một lúc thì người lưu sau có nguy cơ ghi đè làm mất tệp vừa thêm của người lưu trước.

Hệ thống giải quyết bằng bảng `vault_meta (secret_id, manifest_version, updated_at)` trong SQLite:
1. Khi mở kho (`GET /api/secret`), server trả kèm header `X-ZKV-Version: <N>` (ví dụ `1`).
2. Mỗi lần cập nhật kho (`PUT /api/secret`), trình duyệt gửi kèm `X-ZKV-If-Version: 1`.
3. Nếu `manifest_version` trên server vẫn là `1` → lưu thành công và nâng lên `2`.
4. Nếu một thiết bị khác đã nhanh tay lưu lên `2` trước đó → server từ chối ngay với mã **`409 VERSION_CONFLICT`** (không ghi đè và không xoá nhầm các khối mới!), nhắc người dùng bấm **↻ Làm mới** để đồng bộ cây thư mục mới nhất.

---

## Ba bảng SQLite trong `data/vault.db`

| Bảng | Các cột | Vai trò |
|---|---|---|
| `secrets` | `id`, `created_at`, `expires_at` | Quản lý thời hạn sống (TTL 7 ngày) của kho/bản ghi gốc |
| `vault_meta` | `secret_id`, `manifest_version`, `updated_at` | Đếm số phiên bản bản đồ kho phục vụ chống ghi đè đồng thời (`409`) |
| `secret_chunks` | `secret_id`, `blob_id`, `chunk_index`, `size`, `created_at`, `expires_at` | Theo dõi các khối `.part` trên MinIO để kiểm soát hạn mức (2 GB/tệp, 5 GB/kho) và dọn rác |
