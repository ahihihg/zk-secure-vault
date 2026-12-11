# 01 — Kiến trúc Hệ thống ZK-Vault Drive

Tài liệu này giải thích kiến trúc tổng thể của **ZK-Vault Drive**: cách trình duyệt, máy chủ Node.js, cơ sở dữ liệu SQLite và bộ lưu trữ S3/MinIO phối hợp với nhau để vận hành như một ổ đĩa đám mây hoàn chỉnh nhưng **máy chủ hoàn toàn không biết người dùng đang lưu gì**.

> **Chú thích nhanh:** Toàn bộ các thuật ngữ như *Zero-Knowledge*, *Hybrid Storage*, *Metadata*, *Flat Storage*, *Optimistic Locking*, *GC*, *ECIES* đều được giải thích chi tiết trong [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).

---

## 1. Bức tranh Tổng quan

```text
┌────────────────────────────────────┐        ┌─────────────────────────────────────────────┐
│  TRÌNH DUYỆT NGƯỜI DÙNG (CLIENT)   │        │  MÁY CHỦ ỨNG DỤNG (SERVER — Node.js)        │
│                                    │  HTTP  │                                             │
│  public/index.html, app.js, css    │ /HTTPS │  src/server.js (cổng mặc định 8787)         │
│  src/crypto.js   (mã hoá 0x04..08) │◄──────►│  ├─ /api/secret*  (Quản lý Kho & khối .part)│
│  src/keycode.js  (đọc key ZKV1-…)  │        │  ├─ /api/share*   (Chia sẻ chỉ đọc #s=…)    │
│  src/zip.js      (nén .zip luồng)  │        │  ├─ /api/drop*    (Hòm nhận tệp #d=…)       │
│  src/diff.js     (so sánh phiên)   │        │  └─ /api/health   (Trạng thái & hạn mức)    │
│  src/search.js   (tìm mờ & gần đây)│        │                                             │
│                                    │        │  SQLite (data/vault.db — chỉ giữ metadata): │
│  • Giải mã bản đồ 0x05 trên RAM    │        │   1. secrets       (vòng đời & hạn tự huỷ)  │
│  • Hiển thị Lưới/Danh sách & tìm mờ│        │   2. vault_meta    (số phiên bản chống đè)  │
│  • Tạo/sửa .txt, xem trước Ảnh/PDF │        │   3. secret_chunks (chỉ số khối & committed)│
│  • Lịch sử 10 bản & Side-by-Side   │        │   4. shares        (hạn & chế độ liên kết)  │
│  • Thùng rác 30 ngày & Chọn nhiều  │        │   5. share_blobs   (phạm vi blob được đọc)   │
│  • Chia sẻ & tự đồng bộ thư mục    │        │   6. drops         (hạn & số lượt hòm nhận) │
│  • Hòm nhận tệp một chiều (#d=…)   │        │   7. drop_items    (danh sách bài chờ duyệt)│
│  • Cắt lát 4 MB · Tệp ≤2GB · Kho 5G│        │   8. drop_blobs    (bảo vệ khối chờ duyệt)  │
└────────────────────────────────────┘        │                                             │
                                              │  MinIO / R2 / S3 (src/s3.js — phẳng 100%):  │
                                              │   ├─ <id>.zkv                     (0x05)    │
                                              │   ├─ <id>/<blobId>/<i>.part       (0x04)    │
                                              │   ├─ shares/<shareId>.zks         (0x06)    │
                                              │   ├─ drops/<dropId>.zkd           (0x08)    │
                                              │   └─ drops/<dropId>/items/<id>.zke(0x07)    │
                                              └─────────────────────────────────────────────┘
```

### Ý tưởng phân chia trách nhiệm (Kiến trúc Hybrid 2 tầng)
Thay vì nhét toàn bộ tệp nặng hàng GB vào một cơ sở dữ liệu (làm phình tệp SQLite và chậm truy vấn), hệ thống tách đôi rõ ràng:
- **SQLite (`data/vault.db`)** — *"Cuốn sổ cái siêu nhẹ"* tích hợp sẵn qua `node:sqlite`: chỉ lưu *metadata* *(dữ liệu mô tả như thời điểm tạo, thời điểm tự huỷ, số phiên bản chống ghi đè, chỉ số khối đã tải lên hay chưa)*. SQLite **không bao giờ** giữ nội dung tệp hay tên thư mục.
- **MinIO / Amazon S3 / Cloudflare R2 (`src/s3.js`)** — *"Kho hàng vật lý phẳng"*: lưu 100% các gói nhị phân đã mã hoá dưới tên ngẫu nhiên bằng chữ-số hex. Dù kẻ xấu tải toàn bộ bucket S3 lẫn `vault.db`, họ vẫn mù hoàn toàn về nội dung và cấu trúc cây thư mục.

---

## 2. Nguyên lý cốt lõi: "Cây thư mục logic ở Client — Lưu trữ phẳng trên S3"

Hệ thống **không tạo thư mục thật** trên server hay trên S3. Toàn bộ dữ liệu được đóng gói thành **5 loại gói nhị phân chuẩn** *(mỗi gói đánh dấu phiên bản bằng đúng byte đầu tiên để tránh nhầm lẫn loại dữ liệu)*:

1. **Bản đồ Kho (`<id>.zkv` — byte đầu `0x05`, Drive Manifest):**
   Gói JSON nhỏ (vài KB đến tối đa `10 MB`) được mã hoá bằng `encKey`. Nó đóng vai trò như "mục lục bí mật" chứa: cây thư mục/tệp `nodes` liên kết qua `parentId`, khoá riêng `(fileKey, blobId, noncePrefix)` của từng tệp, lịch sử `versions[]` (tối đa `10` bản/tệp), mảng `trash[]` (thùng rác 30 ngày), danh sách liên kết `fileShares[]` & `folderShares[]`, khoá riêng `folderDrops[]` cho hòm nhận tệp và danh sách mở gần đây `recentAccess[]` (tối đa `20` mục).
2. **Khối dữ liệu (`<id>/<blobId>/<i>.part` — byte đầu `0x04`, Chunk Part):**
   Mọi tệp tin (từ tệp `.txt` vài chục byte, phiên bản lịch sử cũ, tệp trong thùng rác, cho đến tệp video `2 GB`) đều được cắt thành các lát `≤ 4 MB` đánh số `0, 1, 2…`, mã hoá độc lập bằng `fileKey` riêng của tệp theo chuẩn **STREAM AEAD** rồi xếp phẳng ngang hàng trên S3.
3. **Bản đồ Chia sẻ (`shares/<shareId>.zks` — byte đầu `0x06`, Share Manifest):**
   Gói chia sẻ chỉ đọc (`ro`, tối đa `2 MB`) được mã hoá bằng `shareEncKey` dẫn xuất từ `shareKey` nằm sau dấu `#` trong liên kết `#s=…`. Hỗ trợ cả chia sẻ **1 tệp** (`kind: "file"`) lẫn **cả nhánh thư mục con** (`kind: "folder"`).
4. **Thông tin Hòm nhận tệp (`drops/<dropId>.zkd` — byte đầu `0x08`, Drop Info):**
   Gói nhỏ (`≤ 64 KB`) được mã hoá bằng khoá dẫn xuất từ `dropToken` nằm trong liên kết `#d=…`. Chứa tiêu đề, mô tả hòm nhận và **khoá công khai ECDH P-256 (`pubKey`)** giúp người ngoài mở link là biết hòm tên gì và có ngay ổ khoá để mã hoá tệp gửi vào.
5. **Phong bì gửi tệp (`drops/<dropId>/items/<itemId>.zke` — byte đầu `0x07`, Drop Envelope):**
   Gói niêm phong siêu dữ liệu tệp vừa gửi lên (tên tệp, dung lượng, ghi chú người gửi, `fileKey`, `blobId`, `noncePrefix`) bằng mật mã lai **ECIES ECDH P-256** (`≤ 64 KB`). Chỉ **khoá bí mật `privKey`** cất kín trong `<id>.zkv` của chủ kho mới mở được phong bì này.

### Minh hoạ sự khác biệt giữa Góc nhìn Người dùng và Thực tế trên S3

```text
GÓC NHÌN NGƯỜI DÙNG (chỉ hiển thị sau khi giải mã <id>.zkv trên trình duyệt)
  🏠 Kho gốc (root)
   ├── 📁 Công việc (id: f_work, parentId: root)
   │    └── 📁 Dự án 2026 (id: f_2026, parentId: f_work)
   │         ├── 📝 ke-hoach.txt (v2 + 1 bản cũ v1)  ──► blob_a1 (hiện tại) + blob_old (v1)
   │         └── 📕 hop-dong.pdf (đang chia sẻ #s=…)  ──► blob_b2
   ├── 📥 Hộp nộp bài (gắn Drop Box #d=…)
   └── 🗑️ Thùng rác (tệp giữ 30 ngày)

THỰC TẾ TRÊN MINIO / CLOUDFLARE R2 (phẳng hoàn toàn, không hề có thư mục "Công việc" hay "Dự án 2026")
  bucket zk-vault/
   ├── 110ceb4b…zkv                              (Bản đồ kho 0x05 đã mã hoá bằng encKey)
   ├── 110ceb4b…/blob_a1/0.part                  (Nội dung mới của ke-hoach.txt)
   ├── 110ceb4b…/blob_old/0.part                 (Nội dung bản cũ v1 của ke-hoach.txt)
   ├── 110ceb4b…/blob_b2/0.part                  (Nội dung hop-dong.pdf)
   ├── shares/9f8e7d6c….zks                      (Gói chia sẻ 0x06 trỏ tới blob_b2)
   ├── drops/5a4b3c2d….zkd                       (Gói thông tin hòm nhận 0x08)
   └── drops/5a4b3c2d…/items/778899aa….zke       (Phong bì ECIES 0x07 chứa tệp người ngoài vừa nộp)
```

### 5 lợi ích trực tiếp của thiết kế này
1. **Ẩn kín 100% cấu trúc kho:** Server không biết kho có bao nhiêu thư mục, lồng sâu bao nhiêu tầng hay tệp nào thuộc thư mục nào.
2. **Mở kho tức thì (`< 10 ms`):** Dán key `ZKV1-…` trình duyệt chỉ tải mỗi `<id>.zkv` vài KB là hiện ra toàn bộ cây thư mục. Mở tệp nào mới tải đúng các khối `.part` của tệp đó.
3. **Đổi tên / Di chuyển tức thì (`0 ms`):** Kéo cả một thư mục nặng nhiều GB sang chỗ khác chỉ cần sửa giá trị `parentId` trong JSON rồi mã hoá lại `<id>.zkv` — **0 byte** dữ liệu `.part` trên S3 phải sao chép lại.
4. **Chia sẻ & Thu nhận tệp không lộ kho gốc:** Chia sẻ `#s=…` đọc thẳng lại các khối `.part` sẵn có qua bảng `share_blobs` (không cần mã hoá lại dữ liệu nặng), còn Hòm nhận tệp `#d=…` nhận bài ẩn danh và khi chủ kho bấm **Nhập vào kho** thì chuyển tiếp quyền sở hữu trong `O(1)` (cũng không cần tải lên lại khối).
5. **Xử lý tệp nhiều GB không tràn RAM:** Cắt lát `file.slice(4 MB)` khi tải lên và ghi thẳng từng khối ra đĩa qua `showSaveFilePicker` khi tải xuống.

---

## 3. Vai trò của 8 bảng SQLite trong `data/vault.db`

| Tên bảng | Dữ liệu lưu giữ | Tại sao cần bảng này? |
|---|---|---|
| `secrets` | `id`, `created_at`, `expires_at` | Xác định kho có tồn tại và đã đến hạn tự huỷ TTL hay chưa |
| `vault_meta` | `secret_id`, `manifest_version`, `updated_at` | Đếm số phiên bản bản đồ kho (`1, 2, 3…`) phục vụ **Optimistic Locking** chống ghi đè `409` |
| `secret_chunks` | `secret_id`, `blob_id`, `chunk_index`, `size`, `committed`, `created_at`, `expires_at` | Theo dõi từng khối `.part` để kiểm tra hạn mức tệp/kho, chặn lưu khi thiếu khối (`INCOMPLETE_CHUNKS`), phân biệt khối đã gắn chính thức (`committed=1`) với khối tải dở (`committed=0`) |
| `shares` | `share_id`, `secret_id`, `kind`, `blob_id`, `mode`, `version`, `created_at`, `expires_at` | Quản lý các liên kết chia sẻ chỉ đọc `#s=…` còn hiệu lực và thời hạn hết hạn của riêng liên kết |
| `share_blobs` | `share_id`, `blob_id` | Giới hạn danh sách `blobId` mà người cầm `shareAuthKey` được phép tải khi chia sẻ thư mục |
| `drops` | `drop_id`, `secret_id`, `created_at`, `expires_at`, `max_items`, `max_file_bytes` | Quản lý cấu hình giới hạn (số bài tối đa, dung lượng tối đa mỗi bài, TTL) cho từng Hòm nhận tệp |
| `drop_items` | `item_id`, `drop_id`, `blob_id`, `chunk_count`, `size_bytes`, `created_at` | Hàng đợi các phong bì `0x07` đang chờ chủ kho kiểm duyệt |
| `drop_blobs` | `drop_id`, `blob_id`, `secret_id` | Bảo vệ các khối `.part` do người gửi nộp vào không bị bộ dọn rác kho xoá nhầm trước khi chủ kho nhập chính thức |

---

## 4. Năm Luồng Hoạt động Chính

### Luồng 1: Tạo kho & Mở kho (1 Key = 1 Kho)
1. Người dùng bấm **Tạo kho mới** → trình duyệt sinh `rootKey` ngẫu nhiên 32 byte bằng `crypto.getRandomValues()` và hiển thị dạng `ZKV1-…` (48 ký tự).
2. `HKDF-SHA256` tách `rootKey` thành `encKey` *(giữ kín trên RAM)* và `authKey` *(gửi lên server để server băm ra `id`)*.
3. Trình duyệt đóng gói cây thư mục rỗng thành gói `0x05` và gửi `POST /api/secret`. Khi mở lại trên máy khác, chỉ cần dán `ZKV1-…` → gọi `GET /api/secret` tải `<id>.zkv` về giải mã bằng `encKey`.

### Luồng 2: Tải lên & Tải xuống Tệp lớn nhiều GB
- **Tải lên:** Trình duyệt sinh `(fileKey, blobId, noncePrefix)` riêng cho tệp, dùng **3 worker chạy song song** đọc từng lát `file.slice(4 MB)`, mã hoá thành `.part` (`0x04`) rồi đẩy qua `PUT /api/secret/chunk` (tự thử lại 3 lần nếu lỗi mạng). Sau khi đủ khối, cập nhật `<id>.zkv` qua `PUT /api/secret`.
- **Tải xuống:** Mở hộp thoại lưu trên đĩa qua `showSaveFilePicker` *(hoặc fallback Blob ≤ 250 MB trên trình duyệt không hỗ trợ)*. Trình duyệt tải & giải mã **theo cửa sổ trượt 4 luồng song song**, ghi tuần tự đúng thứ tự `0, 1, 2…` ra đĩa rồi giải phóng RAM ngay lập tức. Nếu phát hiện lỗi thẻ xác thực hay sai dung lượng, gọi `writable.abort()` để không tạo tệp hỏng trên ổ cứng.

### Luồng 3: Chia sẻ Chỉ đọc & Đồng bộ Thư mục (`#s=…`)
1. Chủ kho chọn chia sẻ 1 tệp hoặc 1 thư mục → trình duyệt sinh `shareKey` 32 byte ngẫu nhiên (đưa sau dấu `#s=…`, không gửi lên server), trích nhánh cây con qua `buildFolderShareSubtree()` (loại bỏ `versions[]`), mã hoá thành gói `0x06` và gửi `POST /api/share`.
2. Chủ kho lưu `{ shareId, folderId, shareKey }` (hoặc thông tin file share) vào `folderShares[]` / `fileShares[]` ngay trong `<id>.zkv`.
3. Khi thư mục đang chia sẻ có thêm/sửa/xoá tệp, hàm `commitDriveNodes` tự động đóng gói lại gói `0x06` mới và gọi `PUT /api/share`. Người nhận chỉ cần bấm **Làm mới** trên đúng link `#s=…` cũ để thấy nội dung mới nhất, hoặc tải toàn bộ thư mục thành tệp `.zip` bằng `src/zip.js`.

### Luồng 4: Hòm nhận tệp Ẩn danh một chiều (`#d=…`)
1. Chủ kho tạo Hòm nhận gắn vào một thư mục đích: sinh cặp khoá **ECDH P-256** (`pubKey`, `privKey`) cùng `dropToken`. `privKey` lưu kín trong `<id>.zkv`; `pubKey` và mô tả được mã hoá vào gói `0x08` qua `POST /api/drop`.
2. Người gửi mở `#d=<dropToken>`: tải gói `0x08` lấy `pubKey`, cắt và mã hoá tệp thành các khối `.part` đẩy qua `PUT /api/drop/chunk`, rồi bọc `(fileKey, blobId, tên tệp, ghi chú)` bằng **ECIES P-256** thành phong bì `0x07` gửi `POST /api/drop/submit`.
3. Chủ kho mở kho thấy thông báo ở hộp thư chờ (`#dropInboxBanner`), dùng `privKey` giải mã phong bì `0x07`: nếu bấm **Nhập vào kho**, server giữ lại khối (`keepBlob=1`) và gắn thẳng metadata tệp vào `<id>.zkv` trong `O(1)`; nếu **Từ chối**, server xoá sạch phong bì và các khối `.part`.

### Luồng 5: Thùng rác 30 ngày & Thu gom rác tự động 2 tầng (GC)
- **Xoá mềm vào Thùng rác (`trash[]`):** Mục bị xoá được đưa vào `trash[]` (kèm cả `versions[]` bên trong) trong 30 ngày (`DEFAULT_TRASH_RETENTION_MS`), đồng thời **tự động thu hồi** ngay mọi liên kết `#s=…` và `#d=…` gắn với nhánh đó. Dữ liệu vẫn được giữ trên S3 và tính vào hạn mức `computeVaultTotalBytes(driveNodes, driveTrash)`.
- **Thu gom rác tầng 1 (`syncAndPurgeVaultBlobs`):** Mỗi lần `PUT /api/secret` (khi dọn sạch thùng rác, xoá phiên bản lịch sử cũ hoặc quá 10 bản), client gửi danh sách hợp nhất mọi `blobId` còn dùng trong `X-ZKV-Blob-Ids`. Server xoá ngay khỏi SQLite & S3 các khối không còn nằm trong danh sách (nhưng vẫn bảo vệ các khối trong `drop_blobs` đang chờ duyệt).
- **Thu gom rác tầng 2 (`sweepExpired`):** Tác vụ chạy ngầm mỗi **10 phút** tự động dọn các kho hết hạn TTL, chia sẻ hết hạn, hòm nhận hết hạn và các khối `.part` tải dở (`committed=0`) quá 24 giờ.

---

## 5. Khoá Phiên bản (Optimistic Locking), Tự huỷ (TTL) & Triển khai linh hoạt

- **Chống ghi đè đồng thời (`409 VERSION_CONFLICT`):** `GET /api/secret` trả header `X-ZKV-Version`. Khi bạn lưu `PUT /api/secret`, phải gửi kèm `X-ZKV-If-Version`. Nếu máy khác đã lưu trước khiến `manifest_version` trên SQLite tăng lên, server lập tức chặn với mã `409` để tránh mất dữ liệu âm thầm.
- **Thời gian tự huỷ (TTL):** Mặc định kho mới tạo là **Không tự huỷ** (`ttlSeconds = 0`, `expires_at = 0`). Bạn có thể bật hẹn giờ từ **1 phút (`60s`) đến 10 năm (`315.360.000s`)** hoặc tắt bất cứ lúc nào qua `PATCH /api/secret/expiry` mà không cần tải lại Manifest — lưu ý thao tác này chỉ gia hạn các khối đã chính thức gắn kho (`committed = 1`), không gia hạn khối mồ côi.
- **3 chế độ kết nối S3/MinIO không cần sửa code:** Nhờ `src/s3.js` tự ký `AWS4-HMAC-SHA256`, cùng một mã nguồn chạy được với **Docker Desktop** (tự động `docker compose up -d` mở MinIO trên `127.0.0.1:9000`), **`minio.exe` đơn lẻ** (`AUTO_START_MINIO=0`), hoặc **Cloudflare R2 / Amazon S3** từ xa (`S3_ENDPOINT`).

---

## Chú thích nhanh thuật ngữ dùng trong bài

- **Hybrid Storage:** Phối hợp SQLite (tra cứu nhanh metadata nhỏ) + S3/MinIO (lưu gói nhị phân lớn).
- **Flat Storage (Lưu trữ phẳng):** Đặt toàn bộ tệp tin ngang hàng nhau bằng mã hex trên S3 thay vì tạo thư mục thật.
- **STREAM AEAD / `0x04`:** Mã hoá tệp lớn theo từng lát cắt 4 MB có gắn chỉ số thứ tự và thẻ xác thực.
- **Optimistic Locking (`409`):** Kiểm tra số phiên bản trước khi cho phép ghi đè nhằm bảo vệ dữ liệu khi dùng trên nhiều thiết bị.
- **Garbage Collection (GC) & `committed`:** Tự động dọn các khối rác trên ổ cứng; cột `committed` đánh dấu khối chính thức để không gia hạn nhầm khối tải dở.
- **ECIES ECDH P-256:** Cơ chế mã hoá bất đối xứng giúp người ngoài dùng khoá công khai gửi tệp vào Hòm nhận mà không giải mã ngược được gì trong kho.

👉 Xem giải thích chi tiết và ví dụ cho toàn bộ thuật ngữ tại [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).
