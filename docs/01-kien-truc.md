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
│  src/crypto.js   (mã hoá 0x04..09) │◄──────►│  ├─ /api/secret*  (Quản lý Kho & khối .part)│
│  src/keycode.js  (đọc key ZKV1-…)  │        │  ├─ /api/share*   (Chia sẻ #s=… ro / rw)    │
│  src/zip.js      (nén .zip luồng)  │        │  ├─ /api/drop*    (Hòm nhận tệp #d=…)       │
│  src/diff.js     (so sánh phiên)   │        │  └─ /api/health, /api/ready (Liveness/Ready)│
│  src/search.js   (tìm mờ & gần đây)│        │                                             │
│                                    │        │  SQLite (data/vault.db — WAL, 9 bảng meta): │
│  • Giải mã bản đồ 0x05 trên RAM    │        │   1. secrets            (vòng đời & TTL)    │
│  • Sổ kho cục bộ 0x09 (opt-in)     │        │   2. vault_meta         (CAS version 409)   │
│  • Hiển thị Sky-Blue Grid/List     │        │   3. secret_chunks      (chỉ số & committed)│
│  • Tạo/sửa .txt, xem trước Ảnh/PDF │        │   4. shares             (kind, ro|rw, TTL)  │
│  • Lịch sử 10 bản & Side-by-Side   │        │   5. share_blobs        (whitelist blob)    │
│  • Thùng rác 30 ngày & Chọn nhiều  │        │   6. drops              (hạn mức hòm nhận)  │
│  • Chia sẻ ro/drop/rw & Live Sync  │        │   7. drop_items         (bài chờ duyệt)     │
│  • Hòm nhận tệp một chiều (#d=…)   │        │   8. drop_blobs         (chống spam/xungđột)│
│  • 6 luồng up / 4 luồng down (4MB) │        │   9. pending_s3_deletes (hàng đợi xoá S3)   │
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

Hệ thống **không tạo thư mục thật** trên server hay trên S3. Toàn bộ dữ liệu được đóng gói thành **6 loại gói nhị phân chuẩn (`0x04`–`0x09`)** *(mỗi gói đánh dấu phiên bản bằng đúng byte đầu tiên để tránh nhầm lẫn loại dữ liệu)* kết hợp **Framed Request Body** (`application/vnd.zkv.framed+octet-stream` — `[4B uint32_be metaLen][JSON {"blobIds":[]} ≤ 256 KB][gói 0x05/0x06]`) để chống lỗi `HTTP 431` khi kho có tới `2.000` tệp:

1. **Bản đồ Kho (`<id>.zkv` — byte đầu `0x05`, Drive Manifest):**
   Gói JSON nhỏ (vài KB đến tối đa `10 MB`) được mã hoá bằng `encKey`. Nó đóng vai trò như "mục lục bí mật" chứa: cây thư mục/tệp `nodes` liên kết qua `parentId`, khoá riêng `(fileKey, blobId, noncePrefix)` của từng tệp, lịch sử `versions[]` (tối đa `10` bản/tệp), mảng `trash[]` (thùng rác 30 ngày), danh sách liên kết `fileShares[]` & `folderShares[]` (kèm `mode: "rw"` và `dropId` nếu là thư mục đọc & gửi thêm), khoá riêng `folderDrops[]` cho hòm nhận tệp và danh sách mở gần đây `recentAccess[]` (tối đa `20` mục).
2. **Khối dữ liệu (`<id>/<blobId>/<i>.part` — byte đầu `0x04`, Chunk Part):**
   Mọi tệp tin (từ tệp `.txt` vài chục byte, phiên bản lịch sử cũ, tệp trong thùng rác, cho đến tệp video `2 GB`) đều được cắt thành các lát `≤ 4 MB` đánh số `0, 1, 2…`, mã hoá độc lập bằng `fileKey` riêng của tệp theo chuẩn **STREAM AEAD** rồi xếp phẳng ngang hàng trên S3.
3. **Bản đồ Chia sẻ (`shares/<shareId>.zks` — byte đầu `0x06`, Share Manifest):**
   Gói chia sẻ (`≤ 2 MB`) được mã hoá bằng `shareEncKey` dẫn xuất từ `shareKey` nằm sau dấu `#` trong liên kết `#s=…`. Hỗ trợ chia sẻ **1 tệp** (`kind: "file"`, `mode: "ro"`) lẫn **cả nhánh thư mục con** (`kind: "folder"`, `mode: "ro"` chỉ đọc hoặc `mode: "rw"` đọc & gửi thêm qua kênh `drop` ECIES nhúng sẵn).
4. **Thông tin Hòm nhận tệp (`drops/<dropId>.zkd` — byte đầu `0x08`, Drop Info):**
   Gói nhỏ (`≤ 64 KB`) được mã hoá bằng khoá dẫn xuất từ `dropToken` nằm trong liên kết `#d=…`. Chứa tiêu đề, mô tả hòm nhận và **khoá công khai ECDH P-256 (`pubKey`)** giúp người ngoài mở link là biết hòm tên gì và có ngay ổ khoá để mã hoá tệp gửi vào.
5. **Phong bì gửi tệp (`drops/<dropId>/items/<itemId>.zke` — byte đầu `0x07`, Drop Envelope):**
   Gói niêm phong siêu dữ liệu tệp vừa gửi lên (tên tệp, dung lượng, ghi chú người gửi, `fileKey`, `blobId`, `noncePrefix`) bằng mật mã lai **ECIES ECDH P-256** (`≤ 64 KB`). Chỉ **khoá bí mật `privKey`** cất kín trong `<id>.zkv` của chủ kho mới mở được phong bì này.
6. **Sổ kho cục bộ trên trình duyệt (`localStorage['zkv_local_keyring_v1']` — byte đầu `0x09`, Local Keyring — Opt-in):**
   Chỉ tạo ra khi người dùng chủ động bấm **Lưu máy**. Lưu tối đa `50` kho (`ZKV1-…` + tên gợi nhớ), mã hoá AES-256-GCM bằng **WebAuthn PRF + HKDF-SHA256** *(khoá thiết bị)* hoặc **Mã PIN PBKDF2-HMAC-SHA256 (`310.000` vòng)**; hoàn toàn không gửi lên server.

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

## 3. Vai trò của 9 bảng SQLite trong `data/vault.db` (WAL Mode)

| Tên bảng | Dữ liệu lưu giữ | Tại sao cần bảng này? |
|---|---|---|
| `secrets` | `id`, `created_at`, `expires_at` | Xác định kho có tồn tại và đã đến hạn tự huỷ TTL hay chưa |
| `vault_meta` | `secret_id`, `manifest_version`, `updated_at` | Đếm số phiên bản bản đồ kho (`1, 2, 3…`) phục vụ **Optimistic Locking / CAS** chống ghi đè `409` |
| `secret_chunks` | `secret_id`, `blob_id`, `chunk_index`, `size`, `committed`, `created_at`, `expires_at` | Theo dõi từng khối `.part` để kiểm tra hạn mức tệp/kho/server, chặn lưu khi thiếu khối (`INCOMPLETE_CHUNKS`), phân biệt khối đã gắn chính thức (`committed=1`) với khối tải dở (`committed=0`) |
| `shares` | `share_id`, `secret_id`, `kind`, `blob_id`, `mode`, `version`, `created_at`, `updated_at`, `expires_at` | Quản lý các liên kết chia sẻ `#s=…` (`ro` hoặc `rw` cho thư mục) còn hiệu lực và TTL riêng |
| `share_blobs` | `share_id`, `blob_id` | Whitelist giới hạn đúng các `blobId` mà người cầm `shareAuthKey` được phép tải trong thư mục chia sẻ |
| `drops` | `drop_id`, `secret_id`, `created_at`, `expires_at`, `max_items`, `max_file_bytes` | Quản lý cấu hình giới hạn (số bài tối đa, dung lượng tối đa mỗi bài, TTL) cho từng Hòm nhận tệp |
| `drop_items` | `item_id`, `drop_id`, `secret_id`, `blob_id`, `chunk_count`, `size_bytes`, `created_at`, `expires_at` | Hàng đợi các phong bì `0x07` đang chờ chủ kho kiểm duyệt |
| `drop_blobs` | `blob_id`, `drop_id`, `secret_id`, `item_id`, `created_at` | Khoá chống ghi đè `409 BLOB_CONFLICT`, giới hạn số tệp tải dở chưa nộp (`MAX_DROP_UNSUBMITTED_BLOBS = 10`, TTL 2 giờ) và bảo vệ khối chờ duyệt khỏi GC kho chính |
| `pending_s3_deletes` | `object_key`, `attempts`, `next_retry_at`, `created_at` | **Hàng đợi xoá S3 bền vững (Outbox):** đảm bảo mọi lệnh xoá S3 được thử lại theo backoff mũ (`16` luồng song song) ngay cả khi S3 lỗi tạm thời hoặc server khởi động lại |

---

## 4. Sáu Luồng Hoạt động Chính

### Luồng 1: Tạo kho & Mở kho (1 Key = 1 Kho)
1. Người dùng bấm **Tạo kho mới** → trình duyệt sinh `rootKey` ngẫu nhiên 32 byte bằng `crypto.getRandomValues()` và hiển thị dạng `ZKV1-…` (48 ký tự) kèm **modal bắt buộc lưu key 1 lần**.
2. `HKDF-SHA256` tách `rootKey` thành `encKey` *(giữ kín trên RAM)* và `authKey` *(gửi lên server để server băm ra `id`)*.
3. Trình duyệt đóng gói cây thư mục rỗng thành gói `0x05` (dạng Framed Body) và gửi `POST /api/secret` (trả `409 VAULT_EXISTS` nếu kho đã tồn tại). Trong tab đang mở, `sessionStorage` giữ tạm key/folder để F5 không mất phiên và tự xoá khi đóng tab hoặc bấm **Đóng kho**.

### Luồng 2: Tải lên & Tải xuống Tệp lớn nhiều GB
- **Tải lên:** Trình duyệt sinh `(fileKey, blobId, noncePrefix)` riêng cho từng tệp, dùng **shared worker pool 6 luồng chạy song song** (`UPLOAD_CONCURRENCY = 6`) trên toàn bộ lô tệp, đọc từng lát `file.slice(4 MB)`, mã hoá thành `.part` (`0x04`) rồi đẩy qua `PUT /api/secret/chunk` (tự thử lại tối đa **`4` lần**, tôn trọng `Retry-After` khi gặp `429`). Sau khi đủ khối, cập nhật `<id>.zkv` qua `PUT /api/secret` (Framed Body).
- **Tải xuống:** Mở hộp thoại lưu trên đĩa qua `showSaveFilePicker` *(hoặc fallback Blob ≤ 250 MB trên trình duyệt không hỗ trợ)*. Trình duyệt tải & giải mã **theo cửa sổ trượt 4 luồng song song** (`DOWNLOAD_CONCURRENCY = 4`), ghi tuần tự đúng thứ tự `0, 1, 2…` ra đĩa rồi giải phóng RAM ngay lập tức. Nếu phát hiện lỗi thẻ xác thực hay sai dung lượng, gọi `writable.abort()` để không tạo tệp hỏng trên ổ cứng.

### Luồng 3: Chia sẻ Tệp / Thư mục 3 quyền & Đồng bộ Trực tiếp (`#s=…`)
1. Chủ kho chọn chia sẻ 1 tệp (`ro`) hoặc 1 thư mục với **3 chế độ quyền**:
   - **Chỉ đọc (`ro`):** Sinh `shareKey` 32 byte đặt sau dấu `#s=…`, trích nhánh cây con qua `buildFolderShareSubtree()` (loại bỏ `versions[]`), mã hoá gói `0x06` và gửi `POST /api/share`.
   - **Chỉ nhận tệp (`drop`):** Tạo Hòm nhận một chiều `#d=…` gắn vào thư mục đó (ECIES P-256).
   - **Đọc & gửi thêm (`rw`):** Tạo gói `0x06` (`mode: "rw"`) **nhúng kèm kênh `drop` công khai** (không có `privKey`) để người nhận vừa xem/tải `.zip` vừa gửi thêm tệp vào hàng đợi duyệt của chủ kho.
2. Chủ kho lưu binding vào `folderShares[]` / `fileShares[]` (và `folderDrops[]` nếu `drop`/`rw`) ngay trong `<id>.zkv`.
3. Khi thư mục đang chia sẻ có thêm/sửa/xoá tệp, hàm `syncAffectedFolderShares()` tự động đóng gói lại gói `0x06` mới và gọi `PUT /api/share`. Người nhận chỉ cần bấm **Làm mới** trên đúng link `#s=…` cũ để thấy nội dung mới nhất, hoặc tải toàn bộ thư mục thành tệp `.zip` bằng `src/zip.js`.

### Luồng 4: Hòm nhận tệp Ẩn danh một chiều (`#d=…`)
1. Chủ kho tạo Hòm nhận gắn vào một thư mục đích: sinh cặp khoá **ECDH P-256** (`pubKey`, `privKey`) cùng `dropToken`. `privKey` lưu kín trong `<id>.zkv`; `pubKey` và mô tả được mã hoá vào gói `0x08` qua `POST /api/drop`.
2. Người gửi mở `#d=<dropToken>`: tải gói `0x08` lấy `pubKey`, cắt và mã hoá tệp thành các khối `.part` đẩy qua `PUT /api/drop/chunk`, rồi bọc `(fileKey, blobId, tên tệp, ghi chú)` bằng **ECIES P-256** thành phong bì `0x07` gửi `POST /api/drop/submit`.
3. Chủ kho mở kho thấy thông báo ở hộp thư chờ (`#dropInboxBanner`), dùng `privKey` giải mã phong bì `0x07`: nếu bấm **Nhập vào kho**, server giữ lại khối (`keepBlob=1`) và gắn thẳng metadata tệp vào `<id>.zkv` trong `O(1)`; nếu **Từ chối**, server xoá sạch phong bì và các khối `.part`.

### Luồng 5: Thùng rác 30 ngày & Thu gom rác bền vững (GC + Outbox)
- **Xoá mềm vào Thùng rác (`trash[]`):** Mục bị xoá được đưa vào `trash[]` (kèm cả `versions[]` bên trong) trong 30 ngày (`DEFAULT_TRASH_RETENTION_MS`), đồng thời **tự động thu hồi** ngay mọi liên kết `#s=…` và `#d=…` gắn với nhánh đó. Dữ liệu vẫn được giữ trên S3 và tính vào hạn mức `computeVaultTotalBytes(driveNodes, driveTrash)`.
- **Thu gom rác tầng 1 (`syncAndPurgeVaultBlobsInTx`):** Mỗi lần `PUT /api/secret`, client gửi danh sách hợp nhất mọi `blobId` còn dùng trong Framed Body. Server ghi mọi `object_key` không còn tham chiếu vào bảng hàng đợi `pending_s3_deletes` ngay trong transaction (vẫn bảo vệ `drop_blobs` đang chờ duyệt), rồi `flushPendingS3Deletes()` xoá song song tối đa `16` luồng và thử lại backoff nếu S3 lỗi tạm thời.
- **Thu gom rác tầng 2 (`sweepExpired`):** Tác vụ chạy ngầm ngay lúc khởi động và định kỳ mỗi **10 phút** tự động dọn kho hết hạn TTL, chia sẻ hết hạn, hòm nhận hết hạn, blob tải dở của hòm nhận (`> 2 giờ`) và khối `.part` tải dở (`committed=0`, `> 24 giờ`).

### Luồng 6: Sổ kho mã hoá cục bộ trên trình duyệt (`0x09` — Opt-in)
1. Người dùng bấm **Lưu máy** trên thanh công cụ hoặc trong modal tạo kho mới để lưu key kèm tên gợi nhớ ngay trên thiết bị hiện tại (tối đa `50` kho).
2. Lần đầu thiết lập, trình duyệt cho chọn **Khoá thiết bị (WebAuthn PRF)** *(khả dụng trên `localhost`/HTTPS)* hoặc **Mã PIN cục bộ (PBKDF2 310.000 vòng)**, sau đó mã hoá gói `0x09` ghi vào `localStorage['zkv_local_keyring_v1']`.
3. Khi quay lại màn hình chào, sổ kho hiện ở trạng thái **Đã khoá**; mở khoá bằng thiết bị/PIN để bấm mở nhanh từng kho, đổi tên, khoá lại (xoá RAM) hoặc xoá sổ kho (xác nhận 2 bước).

---

## 5. Khoá Phiên bản (CAS), Readiness/Shutdown, TTL & 4 Phương án Triển khai

- **Chống ghi đè đồng thời (`withVaultLock` + Atomic CAS `409`):** `GET /api/secret` trả header `X-ZKV-Version`. Khi lưu `PUT /api/secret`, bắt buộc gửi kèm `X-ZKV-If-Version`. Server xếp hàng tuần tự theo `secretId` qua `withVaultLock()` và thực hiện câu lệnh SQL Compare-And-Swap (`BEGIN IMMEDIATE`) — nếu máy khác đã lưu trước khiến `manifest_version` tăng lên, server lập tức chặn với mã `409 VERSION_CONFLICT`.
- **Thời gian tự huỷ (TTL):** Mặc định kho mới tạo là **Không tự huỷ** (`ttlSeconds = 0`, `expires_at = 0`). Có thể bật hẹn giờ từ **1 phút (`60s`) đến 10 năm (`315.360.000s`)** hoặc tắt bất cứ lúc nào qua `PATCH /api/secret/expiry` — chỉ gia hạn khối `committed = 1`.
- **Readiness & Graceful Shutdown:** `GET /api/ready` kiểm tra thật SQLite + `s3.headBucket()` (cache `READY_CACHE_MS = 3000ms`), trả `503` khi đang tắt máy hoặc mất kết nối. Khi nhận `SIGTERM`/`SIGINT`, server xả hàng đợi `pending_s3_deletes` và đóng SQLite sạch trước khi thoát (`SHUTDOWN_TIMEOUT_MS = 15s`).
- **4 chế độ triển khai không cần sửa code:**
  1. **Docker Desktop local:** `npm start` tự động `docker compose up -d` mở MinIO trên `127.0.0.1:9000`.
  2. **`minio.exe` đơn lẻ:** Chạy binary MinIO kèm `AUTO_START_MINIO=0`.
  3. **Cloudflare R2 / Amazon S3 từ xa:** Đặt `S3_ENDPOINT`, `S3_BUCKET`, `S3_REGION` (`auto` với R2) và credential riêng.
  4. **Docker Production + Caddy TLS:** Dùng `Dockerfile`, `docker-compose.prod.yml` và `Caddyfile.example` (bắt buộc đổi credential khỏi `minioadmin` khi `NODE_ENV=production`).

---

## Chú thích nhanh thuật ngữ dùng trong bài

- **Hybrid Storage:** Phối hợp SQLite (tra cứu nhanh metadata nhỏ) + S3/MinIO (lưu gói nhị phân lớn).
- **Flat Storage (Lưu trữ phẳng):** Đặt toàn bộ tệp tin ngang hàng nhau bằng mã hex trên S3 thay vì tạo thư mục thật.
- **STREAM AEAD / `0x04`:** Mã hoá tệp lớn theo từng lát cắt 4 MB có gắn chỉ số thứ tự và thẻ xác thực.
- **Optimistic Locking (`409`):** Kiểm tra số phiên bản trước khi cho phép ghi đè nhằm bảo vệ dữ liệu khi dùng trên nhiều thiết bị.
- **Garbage Collection (GC) & `committed`:** Tự động dọn các khối rác trên ổ cứng; cột `committed` đánh dấu khối chính thức để không gia hạn nhầm khối tải dở.
- **ECIES ECDH P-256:** Cơ chế mã hoá bất đối xứng giúp người ngoài dùng khoá công khai gửi tệp vào Hòm nhận mà không giải mã ngược được gì trong kho.

👉 Xem giải thích chi tiết và ví dụ cho toàn bộ thuật ngữ tại [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).
