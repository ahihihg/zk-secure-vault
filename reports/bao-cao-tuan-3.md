# BÁO CÁO TIẾN ĐỘ TUẦN 3

**PROJECT 1**  
**GVHD:** NGUYỄN HOÀNG LONG

---

## 1. Tên đề tài
**Zero-Knowledge Secure Vault & Secret Sharing Platform**

## 2. Mục tiêu của tuần
Sau khi hoàn thành các bản prototype thử nghiệm ở Tuần 1 (chỉ gửi đoạn văn bản 200 từ) và Tuần 2 (gộp chung 1 tệp nhỏ ≤ 20 MB trên RAM), mục tiêu của Tuần 3 là **tái cấu trúc và nâng cấp toàn diện hệ thống thành một nền tảng ổ đĩa đám mây mã hóa thuần khiết — ZK-Vault Drive ("1 Key = 1 Kho lưu trữ đa tệp & đa thư mục")**:
- **a.** Loại bỏ hoàn toàn cơ chế gửi văn bản 200 từ và gói gộp đơn lẻ của bản prototype cũ; thiết kế **kiến trúc mã hóa chia khối cố định 4 MB theo chuẩn STREAM AEAD (`0x04`)** giúp mở rộng dung lượng lên **2 GB/tệp** và **5 GB/kho** mà không tràn RAM trình duyệt.
- **b.** Nghiên cứu và triển khai mô hình **1 key duy nhất quản lý cả một ổ đĩa lưu trữ chứa nhiều tệp lớn và cây thư mục lồng nhau nhiều tầng (`VERSION_DRIVE = 0x05`)** với nguyên tắc Zero-Knowledge tuyệt đối (ẩn kín cả tên tệp, tên thư mục và cấu trúc cha-con).
- **c.** Nâng cấp backend Hybrid (SQLite + MinIO S3) hỗ trợ **lưu trữ vật lý phẳng**, bổ sung **khóa lạc quan chống ghi đè đồng thời (Optimistic Locking — `409 Conflict`)** và **tự động thu hồi khối rác (Garbage Collection)**.
- **d.** Thiết kế lại giao diện thành **không gian làm việc Cloud Drive toàn khung** (hỗ trợ điều hướng Breadcrumb, tải nhiều tệp/cả thư mục, kéo-thả, đổi tên, di chuyển, xóa đệ quy, tìm kiếm tức thì và **trình tạo/xem/sửa trực tiếp tệp văn bản `.txt` ngay trong thư mục**); đồng thời hoàn thiện bộ kiểm thử tự động và tài liệu kỹ thuật.

---

## 3. Nội dung thực hiện & Giải thích cơ chế hoạt động

### a. Mở rộng dung lượng tệp lớn bằng mã hóa chia khối STREAM AEAD (`VERSION_CHUNK_PART = 0x04`)

#### 1. Lý do chọn Mảng chỉ mục (Indexed Chunks) kết hợp AAD thay vì Danh sách liên kết (Linked List)
Ở prototype Tuần 2, tệp được đọc nguyên khối vào `ArrayBuffer` trên RAM nên bị giới hạn ở 20 MB. Khi thiết kế cơ chế chia khối (chunking) cho tệp hàng GB, nhóm đã đối chiếu hai hướng tiếp cận:
- **Danh sách liên kết (khối `i` chứa con trỏ tới khối `i+1`):** Muốn đọc khối thứ `k` phải tải và giải mã tuần tự từ khối `0 → k` (`O(n)`), không thể tải song song đa luồng để tối ưu băng thông, và gây ngược chiều khi vừa đọc luồng tệp từ đầu vừa tải lên.
- **Mảng chỉ mục cố định `4 MB/khối` + móc xích xác thực AAD (phương án triển khai):** Đánh số khối `0, 1, …, totalChunks - 1` cho phép tải/upload song song đa luồng và truy cập ngẫu nhiên `O(1)`, trong khi vẫn chống tráo thứ tự và cắt cụt chặt chẽ bằng toán học nhờ cấu trúc Nonce + AAD.

#### 2. Cấu trúc mật mã của từng khối `.part` (`src/crypto.js`)
Mỗi tệp trong kho (kể cả tệp `.txt` tạo trực tiếp hay tệp video hàng GB) được sinh độc lập bộ 3 tham số ngẫu nhiên bằng CSPRNG (`crypto.getRandomValues`):
- `fileKey` (`32 byte`): khóa AES-256-GCM riêng biệt của tệp.
- `blobId` (`16 byte` → `32 ký tự hex`): định danh phẳng trên MinIO tại `<id>/<blobId>/<i>.part`.
- `noncePrefix` (`8 byte`): tiền tố cố định của tệp để tạo Nonce 12 byte.

Với khối thứ `i` (`0 <= i < totalChunks`), đặt cờ kết thúc `isLast = (i === totalChunks - 1)`:

```text
1. Nonce 12 byte (IV_i) — đảm bảo 100% không bao giờ trùng lặp IV trên cùng fileKey:
   +------------------------+---------------------------+
   | noncePrefix (8 byte)   | uint32_be(i) (4 byte)     |  = 12 byte (96 bit)
   +------------------------+---------------------------+

2. Dữ liệu xác thực kèm theo (AAD_i) — "móc xích mật mã" 38 byte:
   +--------+------------------------+--------------------+--------------------+
   | 0x04   | ASCII(blobId) (32 B)   | uint32_be(i) (4 B) | isLast (0x00|0x01) | = 38 byte
   +--------+------------------------+--------------------+--------------------+

3. Định dạng gói .part lưu trên MinIO (<id>/<blobId>/<i>.part):
   +--------------------+-------------------------------+------------------+
   | 0x04 (1 byte)      | Ciphertext của lát cắt ≤ 4 MB | GCM Tag (16 B)   |
   +--------------------+-------------------------------+------------------+
```

- **Chống trùng IV tuyệt đối:** Bộ đếm `uint32_be(i)` cho phép tới `2³²` khối × 4 MB = **16 TB / tệp** không bao giờ trùng Nonce.
- **Chống đảo thứ tự khối:** Đổi chỗ `0.part` và `1.part` làm lệch `uint32_be(i)` trong `IV_i` và `AAD_i` → thẻ GCM báo lỗi `AUTH_FAILED` ngay lập tức.
- **Chống cắt cụt khối cuối (Truncation Attack):** Xóa mất khối cuối trên MinIO khiến khối áp chót (vốn niêm phong với `isLast = 0x00`) không thể giả làm `isLast = 0x01`, đồng thời lệch với `totalChunks` trong bản đồ kho → bị chặn kép ở cả tầng luồng và tầng bản đồ.
- **Chống ghép tráo khối giữa hai tệp (Splice Attack):** Khác `fileKey` và khác `blobId` trong `AAD_i` → `AUTH_FAILED`.
- **Chi phí lưu trữ tối ưu:** Mỗi khối 4 MB chỉ tăng thêm đúng **17 byte** (`1B version + 16B tag`).

#### 3. Cơ chế truyền tải không tràn RAM trình duyệt (`public/app.js`)
- **Chiều tải lên (`uploadBlobBytesInChunks`):** Chạy tối đa **3 worker song song** (`UPLOAD_CONCURRENCY = 3`). Mỗi worker chỉ cắt đúng **4 MB** trực tiếp từ đĩa qua `file.slice(start, end).arrayBuffer()`, mã hóa và gửi `PUT /api/secret/chunk` (tự động retry 3 lần nếu lỗi mạng tạm thời). Xong khối nào bộ thu gom rác (GC) giải phóng ngay khối đó → RAM trình duyệt luôn giữ ở mức **~15–25 MB** dù tải tệp 2 GB.
- **Chiều tải xuống (`downloadChunkedFileToBlob`):** Tải theo cửa sổ trượt **4 khối song song**. Giải mã xong khối nào lập tức bọc vào `new Blob([plainChunk])` để chuyển sang vùng nhớ **Browser Blob Storage** (ngoài V8 JS Heap, tự đẩy ra đĩa tạm khi lớn), cuối cùng nối tham chiếu zero-copy bằng `new Blob(partBlobs)` và lưu tệp gốc về máy.

---

### b. Kiến trúc "1 Key = 1 Ổ đĩa đa tệp & cây thư mục lồng nhau" (`VERSION_DRIVE = 0x05`)

#### 1. Nguyên lý "Cây thư mục logic ở Client — Lưu trữ vật lý phẳng trên MinIO"
Thay vì tạo thư mục thật trên S3 làm lộ cấu trúc dữ liệu, hệ thống tách biệt hoàn toàn hai tầng:

```text
Master Key K (32 byte — hiển thị cho người dùng dạng chuỗi ZKV1-… 48 ký tự)
 ├── HKDF-SHA256(K, "zkv1/auth") ──► authKey ──► SHA-256 ──► id (32 ký tự hex)
 └── HKDF-SHA256(K, "zkv1/enc")  ──► encKey (chỉ nằm trong RAM trình duyệt)
                                        │
                                        ▼ giải mã <id>.zkv (gói Drive Manifest 0x05, chỉ vài KB)

GÓC NHÌN TRÌNH DUYỆT (Cây thư mục lồng nhau không giới hạn độ sâu):
  Kho gốc (id: "root")
   ├── Thư mục: "Công việc" (id: f_1, parentId: "root")
   │    └── Thư mục con: "Dự án 2026" (id: f_2, parentId: f_1)
   │         ├── Tệp: "ke-hoach.txt"    ──► (blobId_1, fileKey_1, noncePrefix_1)
   │         └── Tệp: "hop-dong.pdf"    ──► (blobId_2, fileKey_2, noncePrefix_2)
   └── Tệp: "du-lieu-lon-9mb.bin"       ──► (blobId_3, fileKey_3, noncePrefix_3, 3 khối)

THỰC TẾ TRÊN MINIO S3 (Phẳng hoàn toàn — Server mù cấu trúc):
  bucket zk-vault/
   ├── <id>.zkv                         (Bản đồ kho đã mã hóa bằng encKey)
   ├── <id>/<blobId_1>/0.part           (Khối mã hóa bằng fileKey_1)
   ├── <id>/<blobId_2>/0.part           (Khối mã hóa bằng fileKey_2)
   └── <id>/<blobId_3>/0.part..2.part   (3 khối 4 MB mã hóa bằng fileKey_3)
```

- **Mở kho tức thì (< 10 ms):** Dán key chỉ tải `<id>.zkv` vài KB là hiển thị toàn bộ cây thư mục; bấm xem hoặc tải tệp nào mới tải các khối `.part` của đúng tệp đó.
- **Đổi tên / Di chuyển tức thì (0 ms):** Chuyển cả một nhánh thư mục nặng hàng GB sang vị trí khác chỉ cần cập nhật trường `parentId` trong JSON rồi mã hóa lại `<id>.zkv` — **0 byte** dữ liệu `.part` trên MinIO phải sao chép.
- **Tìm kiếm Zero-Knowledge:** Ô tìm kiếm lọc trực tiếp trên mảng `nodes` trong RAM (hiển thị kèm đường dẫn vị trí `Kho gốc / Công việc / Dự án 2026`), server không hề biết từ khóa tìm kiếm.

#### 2. Kiểm chứng bất biến cây thư mục (`src/crypto.js`)
- **`sanitizeNodeName()`:** Chặn tên rỗng, quá 255 ký tự hoặc chứa ký tự thoát đường dẫn (`/`, `\`, `\0`, `.`, `..`).
- **`validateDriveNodes()`:** Kiểm tra không trùng `id`, mọi `parentId` trỏ về `"root"` hoặc một `folder` tồn tại, và chạy thuật toán **Cycle Detection** chặn vòng lặp cha-con (`A → B → A` → `CYCLE_DETECTED`).
- **`collectSubtreeIds()`:** Duyệt DFS gom toàn bộ con/cháu của một thư mục phục vụ xóa đệ quy cả nhánh và lọc bỏ thư mục con khỏi danh sách đích đến khi di chuyển.

---

### c. Nâng cấp Backend Hybrid, Khóa phiên bản & Dọn rác tự động (`src/server.js`)
- **Ba bảng SQLite tách bạch trong `data/vault.db`:**
  1. `secrets (id, created_at, expires_at)`: quản lý hạn sống TTL 7 ngày của kho.
  2. `vault_meta (secret_id, manifest_version, updated_at)`: đếm phiên bản bản đồ kho phục vụ chống xung đột.
  3. `secret_chunks (secret_id, blob_id, chunk_index, size, created_at, expires_at)`: theo dõi các khối `.part`, chặn hạn mức **2 GB/tệp** (`MAX_FILE_MB`), **5 GB/kho** (`MAX_VAULT_MB`) và tối đa **2.000 tệp/kho**.
- **Optimistic Locking (`409 VERSION_CONFLICT`):** `GET /api/secret` trả header `X-ZKV-Version`. Khi `PUT /api/secret` gửi kèm `X-ZKV-If-Version` cũ do một thiết bị khác vừa lưu trước đó, server từ chối ngay với mã `409`, bảo toàn nguyên vẹn các tệp mới trên MinIO.
- **Kiểm tra đủ khối & Dọn rác 2 tầng (`validateDriveManifestRequest`, `syncAndPurgeVaultBlobs`, `sweepExpired`):**
  - Bắt buộc mọi `blobId` trong `X-ZKV-Blob-Ids` phải có đủ các khối liên tục từ `0` đến `COUNT - 1` (`400 INCOMPLETE_CHUNKS` nếu thiếu).
  - Khi người dùng xóa tệp/nhánh thư mục hoặc lưu đè tệp `.txt`, server tự động xóa sạch khỏi SQLite và MinIO mọi khối `.part` không còn nằm trong `X-ZKV-Blob-Ids`, giữ nguyên các tệp còn lại.
  - Bộ quét `sweepExpired()` chạy mỗi 10 phút tự động dọn cả kho quá hạn lẫn các khối mồ côi bị tải dở dang.

---

### d. Giao diện Cloud Drive toàn khung, Trình soạn tệp `.txt` & Kiểm thử tự động
- **Giao diện mới (`public/index.html`, `public/style.css`, `public/app.js`):**
  - Thay thế hoàn toàn giao diện 2 cột giới hạn 200 từ của prototype cũ bằng **không gian làm việc Cloud Drive toàn khung**: khởi tạo kho mới bằng 1 click (**✨ Tạo kho mới** hoặc **📤 Tạo kho kèm tệp…**), dán key mở kho tự động, nút **Đóng kho** xóa trắng khóa khỏi RAM.
  - Thanh điều hướng **Breadcrumb** nhiều tầng, ô **Tìm nhanh**, nút **📁 + Thư mục mới**, **⬆ Tải tệp lên** (`multiple`), **📂 Tải cả thư mục** (`webkitdirectory` giữ nguyên cấu trúc thư mục con), kéo-thả trực tiếp vào danh sách, **Đổi tên**, **Chuyển**, **Xoá đệ quy** và thanh tiến trình `<progress>` chuẩn HTML5 tuân thủ chặt CSP.
  - **Trình tạo / xem / sửa trực tiếp tệp văn bản (`.txt`, `.md`, `.json`, …):** bấm **📝 + Tạo tệp .txt** để soạn văn bản không giới hạn độ dài ngay trong thư mục đang mở; bấm vào bất kỳ tệp văn bản nào trong kho để giải mã xem và chỉnh sửa trực tiếp trên trình duyệt.
- **Bộ kiểm thử tự động đạt 100% (50 kiểm tra chuyên sâu cho kiến trúc thuần Drive):**
  - Unit & Server Test (**31/31 pass**): `keycode.test.js` (11), `crypto.test.js` (12), `server.test.js` (8 bài tích hợp lớn bao phủ đa khối, xung đột `409`, xóa chọn lọc, dọn khối mồ côi và Mock MinIO AWS SigV4).
  - End-to-End Test trên trình duyệt Chrome thật (**19/19 pass** trong `test/e2e.cjs`): kiểm tra trọn luồng tạo kho → tạo thư mục lồng 2 cấp → tạo, xem & sửa tệp `ke-hoach.txt` → tải tệp `9 MB` chia 3 khối → mở trên tab thứ 2 → tải tệp `9 MB` về máy → tìm kiếm theo đường dẫn → xóa đệ quy nhánh thư mục → xóa kho.

---

## 4. Kết quả đạt được (So sánh tiến độ Tuần 2 và Tuần 3)

| Tiêu chí / Tính năng | Tuần 2 (Prototype đơn tệp) | Tuần 3 (ZK-Vault Drive hoàn chỉnh) |
| :--- | :--- | :--- |
| **Mô hình sản phẩm** | Gửi 1 đoạn text ≤ 200 từ + tối đa 1 tệp nhỏ | **Ổ đĩa đám mây Zero-Knowledge**: 1 key quản lý tới **2.000 tệp** & **cây thư mục lồng nhau vô hạn** |
| **Dung lượng tối đa** | 20 MB (đọc hết vào RAM, mã hóa 1 lượt) | **2 GB / tệp**, **5 GB / kho** (mở rộng qua `MAX_FILE_MB` / `MAX_VAULT_MB`), chia khối **4 MB** không tràn RAM |
| **Kiến trúc gói mật mã** | Gói gộp đơn `v1` (`0x01`) & `v2` (`0x02`) | Tinh gọn thuần khiết gồm **Drive Manifest (`0x05`)** + **Chunk Part STREAM AEAD (`0x04`)** |
| **Soạn thảo văn bản** | Ô text rời cố định ≤ 200 từ | **Tạo, xem & sửa trực tiếp tệp `.txt`** không giới hạn số từ ngay trong bất kỳ thư mục nào |
| **Cơ sở dữ liệu SQLite** | 1 bảng `secrets` | 3 bảng metadata: `secrets`, **`vault_meta` (khoá phiên bản)**, **`secret_chunks` (quản lý khối)** |
| **Lưu trữ MinIO S3** | 1 object `<id>.zkv` duy nhất | **Lưu phẳng hoàn toàn**: `<id>.zkv` + `<id>/<blobId>/<i>.part`, dọn rác chọn lọc & dọn khối mồ côi |
| **Đồng bộ nhiều thiết bị** | Ghi đè trực tiếp không kiểm soát | **Optimistic Locking** (`X-ZKV-Version` / `X-ZKV-If-Version` → chặn `409 VERSION_CONFLICT`) |
| **Giao diện (UI/UX)** | 2 cột Gửi / Nhận cơ bản | **Cloud Drive Workspace**: Breadcrumb, kéo-thả, tải cả thư mục, đổi tên, di chuyển, xóa đệ quy, tìm kiếm tức thì |
| **Kiểm thử tự động** | Test gói đơn cơ bản | **50 kiểm tra thuần Drive** (31 Unit/Server + **19 E2E trên Chrome thật**), tỷ lệ đạt **100%** |

---

## 5. Minh chứng kết quả

### a. Tài liệu tham khảo bổ sung trong Tuần 3
1. Google Tink — Streaming AEAD (`AES256_GCM_HKDF` Nonce/AAD Chaining): https://developers.google.com/tink/streaming-aead
2. MDN — `Blob.prototype.slice()` & Directory Upload (`webkitdirectory`): https://developer.mozilla.org/en-US/docs/Web/API/Blob/slice
3. RFC 9110 — Optimistic Concurrency Control (`409 Conflict`): https://httpwg.org/specs/rfc9110.html#status.409

### b. Kết quả chạy kiểm thử tự động
- Khởi chạy hệ thống:
  ```bash
  node src/server.js
  ```
- Chạy Unit & Server Test (**31/31 pass**):
  ```bash
  node --test test/keycode.test.js test/crypto.test.js test/server.test.js
  ```
- Chạy End-to-End Test trên trình duyệt Chrome thật (**19/19 pass**):
  ```bash
  node test/e2e.cjs
  ```
- Ảnh minh chứng giao diện (chụp tự động trong `docs/`):
  - *(Chèn ảnh `docs/screenshot-send.png` — Giao diện Cloud Drive Workspace với cây thư mục và tệp 9 MB chia 3 khối)*
  - *(Chèn ảnh `docs/screenshot-open.png` — Giao diện mở kho bằng key và tìm kiếm client-side kèm đường dẫn thư mục)*
  - *(Chèn ảnh MinIO Console `http://127.0.0.1:9001` hiển thị `<id>.zkv` và các khối `.part` phẳng trong bucket `zk-vault`)*

---

## 6. Khó khăn
- **a.** Hệ thống khi chạy cục bộ bằng `node src/server.js` vẫn cần mở **Docker Desktop** để khởi chạy container MinIO S3; trên máy ít RAM việc bật Docker Desktop khá nặng.
- **b.** Khi tải xuống tệp cực lớn (> 2–4 GB), cơ chế gom qua `Blob` tạm của trình duyệt phụ thuộc vào dung lượng trống vùng tạm ổ đĩa hệ thống; muốn tải tệp hàng chục GB cần kết hợp thêm File System Access API (`showSaveFilePicker`) để ghi thẳng từng khối ra đĩa.
- **c.** Toàn bộ kho dùng chung một Master Key duy nhất nên chưa tách được quyền **chia sẻ chỉ đọc (read-only) cho riêng 1 tệp hoặc 1 thư mục con**.

---

## 7. Kế hoạch tuần tiếp theo
- **a.** Phát triển tính năng **Chia sẻ riêng lẻ 1 tệp (Read-Only Share Link)** tận dụng kiến trúc mỗi tệp đã có `(blobId, fileKey, noncePrefix)` độc lập (truyền khóa trong URL fragment `#...` để server không nhìn thấy).
- **b.** Bổ sung chế độ **xem trước an toàn (Preview)** cho tệp ảnh và PDF ngay trong Drive Workspace (tương tự trình xem/sửa `.txt` đã hoàn thiện).
- **c.** Tích hợp luồng ghi thẳng ra đĩa (`showSaveFilePicker`) khi tải tệp lớn và bổ sung hướng dẫn triển khai không cần Docker Desktop (`minio.exe` hoặc Cloudflare R2).
- **d.** Hoàn thiện báo cáo tổng kết đồ án và kịch bản demo bảo vệ.
