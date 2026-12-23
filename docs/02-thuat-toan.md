# 02 — Thuật toán Mật mã & Xử lý Dữ liệu

Tài liệu này giải thích cặn kẽ từng thuật toán phía sau **ZK-Vault Drive**: cách biến một chuỗi key 48 ký tự thành cả ổ đĩa mã hoá, cấu trúc từng byte của **6 định dạng gói nhị phân (`0x04`..`0x09`)**, định dạng **Framed Request Body**, thuật toán so sánh văn bản **LCS / Myers**, tìm kiếm mờ **Damerau–Levenshtein**, xếp hạng **Frecency**, đóng gói **Streaming ZIP** và ký **AWS Signature v4**.

> **Chú thích:** Nếu chưa quen các từ viết tắt như *CSPRNG*, *HKDF*, *Nonce/IV*, *AAD*, *GCM Tag*, *ECDH*, *NFD*, *Big-Endian*, hãy mở song song [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).

---

## 1. Dẫn xuất khoá từ Master Key `K` & Định dạng chuỗi `ZKV1-…` (`src/crypto.js`, `src/keycode.js`)

### Bài toán & Ý tưởng
Người dùng chỉ muốn nhớ/lưu **một chuỗi chìa khoá duy nhất**, nhưng hệ thống lại cần 2 khoá hoàn toàn khác nhau: một khoá để trình duyệt tự giải mã dữ liệu, và một khoá để trình duyệt chứng minh quyền sở hữu với máy chủ — sao cho **máy chủ dù biết khoá xác thực vẫn không bao giờ tính ngược ra khoá giải mã**.

### Cơ chế thực hiện (`deriveKeys`)
1. Khi tạo kho mới, trình duyệt dùng bộ sinh số ngẫu nhiên an toàn mật mã (**CSPRNG** — `crypto.getRandomValues`) tạo ra **Master Key `K`** dài `32 byte` (`256 bit`).
2. `src/keycode.js` mã hoá 32 byte đó theo chuẩn **Base64URL chuẩn tắc** *(chỉ gồm chữ, số, `-`, `_`, không dùng `+`, `/`, `=` để copy/dán URL an toàn)* thành chuỗi đúng `43` ký tự, gắn thêm tiền tố `ZKV1-` để thành **48 ký tự** (ví dụ: `ZKV1-AbCdEf...`).
3. Hàm `deriveKeys(K)` dùng **HKDF-SHA256** *(Hàm dẫn xuất khoá dựa trên băm HMAC-SHA256)* với hai nhãn ngữ cảnh (`info`) tách biệt nhau hoàn toàn:

```text
Master Key K (32 byte ngẫu nhiên — ZKV1-<43 ký tự Base64URL>)
 │
 ├── HKDF-SHA256(K, salt=∅, info="zkv1/enc",  L=32) ──► encKey  (chỉ ở trên RAM trình duyệt, mã hoá <id>.zkv)
 ├── HKDF-SHA256(K, salt=∅, info="zkv1/auth", L=32) ──► authKey (gửi trong HTTP Header Authorization: Bearer …)
 └── SHA-256("zkv1/id" ‖ authKey)[0..15]            ──► id      (32 ký tự hex làm định danh kho trên Server)
```

- **Tách miền toán học (Domain Separation):** Nhờ chuỗi `info` khác nhau (`"zkv1/enc"` vs `"zkv1/auth"`), hai khoá sinh ra độc lập toán học. Server nhận `authKey` để đối chiếu quyền nhưng vô phương tính ngược ra `K` hay `encKey`.
- **Tự tính lại `id`:** Server luôn tự băm `SHA-256("zkv1/id" ‖ authKey)` lấy 16 byte đầu (`32 hex`) làm `id`, không tin `id` do client tự khai báo → kẻ tấn công không thể mạo danh hay ghi đè kho của người khác.

---

## 2. Gói Khối dữ liệu `.part` (`VERSION_CHUNK_PART = 0x04` — STREAM AEAD)

### Bài toán & Ý tưởng
Nếu đọc cả một tệp video 2 GB vào RAM để mã hoá một lần (`single-shot`), trình duyệt sẽ sập ngay vì hết bộ nhớ và không thể tải lên/xuống đa luồng. **STREAM AEAD** giải quyết bằng cách cắt tệp thành các mảnh cố định `4 MB`, rồi dùng công thức toán học "khoá chặt" thứ tự từng mảnh để kẻ xấu không thể tráo mảnh, cắt bớt cuối tệp hay ghép nhầm từ tệp khác.

### Cách tính & Định dạng nhị phân (`createFileCipher`)
Mỗi tệp tin (và mỗi phiên bản cũ khi sửa/tải mới) đều được sinh ngẫu nhiên 3 tham số mới tinh:
- `fileKey` (`32 byte`): khoá AES-256-GCM dùng riêng cho tệp đó.
- `blobId` (`16 byte` → `32 hex`): tên đối tượng phẳng trên S3 (`<id>/<blobId>/<i>.part`).
- `noncePrefix` (`8 byte`): 8 byte đầu ngẫu nhiên cố định của tệp.

Với `chunkSize = 4 MB` (`4.194.304 byte`), tổng số khối là `totalChunks = max(1, ceil(size / chunkSize))` *(ngay cả tệp rỗng 0 byte vẫn tạo đúng 1 khối xác thực để chống tạo tệp giả)*. Ở khối thứ `i` (`0 <= i < totalChunks`), đặt cờ kết thúc `isLast = (i === totalChunks - 1)`:

```text
1. Công thức Nonce / IV 12 byte (IV_i):
   +------------------------+---------------------------+
   | noncePrefix (8 byte)   | uint32_be(i) (4 byte)     |  = 12 byte (96 bit)
   +------------------------+---------------------------+

2. Công thức Dữ liệu xác thực kèm theo 38 byte (AAD_i):
   +--------+------------------------+--------------------+--------------------+
   | 0x04   | ASCII(blobId) (32 B)   | uint32_be(i) (4 B) | isLast (0x00|0x01) | = 38 byte
   +--------+------------------------+--------------------+--------------------+

3. Cấu trúc gói nhị phân lưu trên S3 (<id>/<blobId>/<i>.part — tối thiểu 17 byte):
   +--------+----------------------------------------+--------------------+
   | 0x04   | Ciphertext của lát cắt (0 .. ≤ 4 MB)   | GCM Tag (16 byte)  |
   +--------+----------------------------------------+--------------------+
```

> **Chú thích `uint32_be(i)`:** Ghi chỉ số nguyên `i` thành 4 byte theo thứ tự **Big-Endian** (byte lớn đứng trước). Nhờ bộ đếm 32-bit này kết hợp với `noncePrefix` riêng, một tệp có thể đạt tới $2^{32}$ khối × 4 MB = `16 TB` mà không bao giờ trùng lặp IV.

### 4 lớp bảo vệ toán học của `0x04`
1. **Chống đảo thứ tự khối (`0.part` ↔ `1.part`):** Làm lệch `uint32_be(i)` trong cả `IV_i` và `AAD_i` → giải mã báo `AUTH_FAILED`.
2. **Chống cắt cụt khối cuối (Truncation Attack):** Nếu server xoá trộm mảnh cuối cùng, mảnh kế cuối có `isLast = 0x00` nên không thể giả làm `isLast = 0x01`, đồng thời lệch với `totalChunks` trong bản đồ kho → `TRUNCATED_STREAM` / `AUTH_FAILED`.
3. **Chống ghép tráo giữa hai tệp (Splice Attack):** Mảnh của tệp B có `fileKey` và `blobId` trong `AAD_i` khác hẳn tệp A → bị chặn ngay.
4. **Hao phí cực thấp:** Mỗi khối `4 MB` chỉ tốn thêm đúng **17 byte** (`1B` phiên bản + `16B` thẻ GCM) — tương đương `0,0004%`, nhưng cho phép tải lên/tải xuống đa luồng `O(1)`.

---

## 3. Gói Bản đồ Kho (`VERSION_DRIVE = 0x05` — Drive Manifest)

### Cấu trúc gói nhị phân
Toàn bộ trạng thái ổ đĩa của người dùng được nén thành một JSON duy nhất, mã hoá bằng `encKey` với `IV` 12 byte ngẫu nhiên hoàn toàn mới ở mỗi lần lưu và `AAD = [0x05]` (tối thiểu 29 byte, server giới hạn tối đa `10 MB`):

```text
[0x05 (1 byte)] ‖ [IV ngẫu nhiên (12 byte)] ‖ [Ciphertext JSON] ‖ [GCM Tag (16 byte)]
```

### Cấu trúc JSON đầy đủ bên trong gói `0x05`
```json
{
  "schema": 1,
  "updatedAt": 1765423000000,
  "nodes": [
    { "id": "f_work", "type": "folder", "parentId": "root", "name": "Công việc", "createdAt": 1765400000000, "updatedAt": 1765400000000 },
    {
      "id": "n_plan",
      "type": "file",
      "parentId": "f_work",
      "name": "ke-hoach.txt",
      "mime": "text/plain; charset=utf-8",
      "size": 128,
      "blobId": "8f3a9c1204e7b5d19a003ef812cd4490",
      "fileKey": "<43-char Base64URL>",
      "noncePrefix": "<11-char Base64URL>",
      "chunkSize": 4194304,
      "totalChunks": 1,
      "version": 2,
      "versions": [
        { "version": 1, "name": "ke-hoach.txt", "mime": "text/plain; charset=utf-8", "size": 96, "blobId": "1a2b...", "fileKey": "…", "noncePrefix": "…", "chunkSize": 4194304, "totalChunks": 1, "savedAt": 1765390000000 }
      ],
      "createdAt": 1765390000000,
      "updatedAt": 1765423000000
    }
  ],
  "folderShares": [ { "shareId": "…", "folderId": "f_work", "shareKey": "…", "mode": "rw", "dropId": "…", "createdAt": 1765410000000 } ],
  "fileShares":   [ { "shareId": "…", "nodeId": "n_plan", "blobId": "8f3a...", "shareKey": "…", "name": "ke-hoach.txt", "createdAt": 1765415000000, "expiresAt": 0 } ],
  "folderDrops":  [ { "dropId": "…", "folderId": "f_work", "dropToken": "…", "privKey": "<PKCS#8 Base64URL>", "title": "Hộp nộp báo cáo", "createdAt": 1765420000000, "expiresAt": 0 } ],
  "trash":        [ { "id": "t_old", "deletedAt": 1765421000000, "purgeAt": 1768013000000, "originalParentId": "root", "nodes": [ /* cây con gồm cả versions[] */ ] } ],
  "recentAccess": [ { "nodeId": "n_plan", "lastOpenedAt": 1765422000000, "openCount": 3 } ]
}
```

### Các thuật toán bảo vệ tính toàn vẹn cây thư mục & vòng đời dữ liệu
1. **`sanitizeNodeName()`:** Chặn tên rỗng, dài quá `255` ký tự hoặc chứa ký tự leo thang đường dẫn (`/`, `\`, `\0`, `.`, `..`).
2. **`validateDriveNodes()` (Kiểm chứng cây & Phát hiện chu trình):** Kiểm tra không trùng `id`, mọi `parentId` trỏ về `"root"` hoặc một `folder` có thật, chạy thuật toán **Cycle Detection** chặn vòng lặp cha-con (`A → B → A` → báo lỗi `CYCLE_DETECTED`), đồng thời hợp nhất `allBlobIds` gồm cả bản hiện hành và mảng `versions[]` (giới hạn `MAX_FILE_VERSIONS = 10` bản cũ/tệp).
3. **`collectSubtreeIds()`:** Duyệt cây theo chiều sâu (**DFS**) thu thập mọi con/cháu của một thư mục khi cần xoá nhánh hoặc lọc bỏ chính nó & con cháu khỏi danh sách thư mục đích lúc di chuyển.
4. **Vòng đời phiên bản (`pushFileVersionSnapshot`, `restoreFileVersion`, `deleteFileVersion`):** Khi lưu đè tệp, bản cũ được đóng gói vào đầu `versions[]` (tự cắt bỏ bản vượt quá `10`). Khi khôi phục bản cũ (`restoreFileVersion`), bản hiện hành được đẩy lại vào `versions[]` rồi gỡ bản được chọn ra ngoài để không làm mất lịch sử và không bao giờ trùng `blobId`.
5. **Thùng rác (`validateDriveTrash`, `purgeExpiredTrashEntries`) & Hợp nhất `blobIds`:** Mỗi mục xoá mềm có hạn giữ `DEFAULT_TRASH_RETENTION_MS = 30 ngày`; các mục hết hạn tự động bị lọc bỏ qua `purgeExpiredTrashEntries()`. Khi giải mã/mã hoá `0x05`, `blobIds` được hợp nhất từ **3 nguồn**: tệp đang hoạt động + mọi `versions[]` của tệp đang hoạt động + toàn bộ tệp và `versions[]` nằm trong `trash[]`.
6. **Lọc liên kết mồ côi & Mở gần đây:** Tự động dọn các mục trong `folderShares[]`, `fileShares[]`, `folderDrops[]` trỏ tới `folderId`/`nodeId` không còn trong `nodes`, và chạy `validateRecentAccess()` lọc bỏ tệp đã xoá, giữ tối đa `MAX_RECENT_ACCESS = 20` mục.

---

## 4. Gói Bản đồ Chia sẻ (`VERSION_SHARE = 0x06` — Share Manifest `ro` / `rw`)

### Bài toán & Ý tưởng
Làm sao cho người ngoài xem/tải được **đúng 1 tệp (`ro`) hoặc 1 nhánh thư mục con (`ro` hoặc `rw`)**, tự động đồng bộ khi chủ kho sửa nội dung bên trong, nhưng **tuyệt đối không thể dùng chìa khoá chia sẻ đó để đọc kho gốc hay phiên bản cũ**?

### Cơ chế thực hiện (`deriveShareKeys`, `buildFolderShareSubtree`)
Trình duyệt sinh một khoá ngẫu nhiên `shareKey` (`32 byte` → `43 ký tự Base64URL` đặt sau dấu `#s=` trong URL):

```text
shareKey (32 byte ngẫu nhiên — đặt trong URL fragment #s=…, trình duyệt KHÔNG gửi lên server)
 │
 ├── HKDF-SHA256(shareKey, salt=∅, info="zkv1/share/enc",  L=32) ──► shareEncKey  (mã hoá gói 0x06)
 ├── HKDF-SHA256(shareKey, salt=∅, info="zkv1/share/auth", L=32) ──► shareAuthKey (Bearer gọi /api/share*)
 └── SHA-256("zkv1/share/id" ‖ shareAuthKey)[0..15]              ──► shareId      (32 ký tự hex)
```

Gói `shares/<shareId>.zks` trên S3 (tối đa `2 MB`, `AAD = [0x06]`):
```text
[0x06 (1 byte)] ‖ [IV ngẫu nhiên (12 byte)] ‖ [Ciphertext JSON (kind: "file" | "folder", mode: "ro" | "rw")] ‖ [GCM Tag (16 byte)]
```
- **Chia sẻ Tệp đơn (`kind: "file"`, bắt buộc `mode: "ro"`):** Chứa đúng thông số giải mã của 1 tệp; người nhận tải khối qua `GET /api/share/chunk?index=<n>`.
- **Chia sẻ Thư mục & Live Sync (`kind: "folder"`, `mode: "ro"` hoặc `"rw"`):** Hàm `buildFolderShareSubtree()` trích xuất nhánh con (đưa `parentId` cấp 1 về `"root"` và **xoá sạch `version` / `versions[]`** để giữ cách ly lịch sử). Ở chế độ **`rw` ("Đọc & gửi thêm")**, gói `0x06` nhúng thêm thông tin công khai `drop: { dropId, dropToken, pubKey, description }` (không bao giờ có `privKey`) để người nhận gửi thêm tệp vào hàng đợi duyệt của chủ kho. Nhờ lưu sẵn `{ shareId, folderId, shareKey, mode?, dropId? }` kín trong `folderShares[]` của `<id>.zkv`, mỗi lần chủ kho thay đổi tệp bên trong thư mục đó, trình duyệt tự động đóng gói lại `0x06` và cập nhật qua `PUT /api/share` mà không đổi URL `#s=…`.

---

## 5. Hòm nhận tệp Zero-Knowledge (`VERSION_DROP_INFO = 0x08` & `VERSION_DROP_ENVELOPE = 0x07`)

### Bài toán & Ý tưởng
Khác với chia sẻ chỉ đọc (`#s=…` — nhiều người tải về từ kho), Hòm nhận tệp (`#d=…` — Drop Box) giải quyết chiều ngược lại: **nhiều người lạ nộp tệp vào một thư mục trong kho của bạn mà không ai đọc được dữ liệu trong kho, cũng không đọc được bài của nhau**. Nếu dùng chung 1 khoá đối xứng, người gửi A cầm khoá đó sẽ giải mã trộm được bài của người gửi B; do đó cần chuyển sang **mật mã bất đối xứng**.

### Cấu trúc 2 gói nhị phân & Thuật toán ECIES ECDH P-256
1. **Khởi tạo Hòm nhận (`0x08` — Drop Info):**
   Chủ kho sinh cặp khoá bất đối xứng trên đường cong **ECDH P-256** (`pubKey` 65 byte dạng `0x04 || X || Y`, và `privKey` chuẩn `PKCS#8` cất kín trong `folderDrops[]` của `<id>.zkv`) cùng một chuỗi `dropToken` ngẫu nhiên 32 byte đặt sau `#d=…`:
   ```text
   dropToken (trong URL fragment #d=…)
    ├── HKDF-SHA256(dropToken, info="zkv1/drop/info") ──► dropInfoKey (mã hoá gói 0x08 drops/<dropId>.zkd)
    ├── HKDF-SHA256(dropToken, info="zkv1/drop/auth") ──► dropAuthKey (Bearer cho /api/drop, /api/drop/chunk, /api/drop/submit)
    └── SHA-256("zkv1/drop/id" ‖ dropAuthKey)[0..15]  ──► dropId      (32 ký tự hex)
   ```
   Gói `0x08` (`[0x08 | IV 12B | Ciphertext { title, description, pubKey } | Tag 16B]`) cho phép người giữ link biết tên hòm nhận và lấy `pubKey`.

2. **Nộp tệp bằng ECIES (`0x07` — Drop Envelope, tối thiểu 94 byte):**
   Với từng tệp nộp lên, trình duyệt người gửi mã hoá các khối `≤ 4 MB` (`0x04`) bằng `(fileKey, blobId, noncePrefix)` mới toanh, sau đó sinh **cặp khoá tạm dùng 1 lần `(ephPub, ephPriv)`** trên ECDH P-256:
   - Thực hiện phép trao đổi khoá `sharedSecret = ECDH(ephPriv, pubKey)`.
   - Dẫn xuất khoá bọc phong bì:
     `envelopeKey = HKDF-SHA256(sharedSecret, salt = ephPub ‖ pubKey, info = "zkv1/drop/envelope")`.
   - Mã hoá AES-256-GCM thông tin tệp `(tên tệp, dung lượng, ghi chú, fileKey, blobId, noncePrefix)` kèm `AAD = 0x07 ‖ ephPub ‖ pubKey`:
   ```text
   [0x07 (1B)] ‖ [ephPub (65B: 0x04||X||Y)] ‖ [IV (12B)] ‖ [Ciphertext metadata & fileKey] ‖ [GCM Tag (16B)]
   ```
   Người gửi vứt bỏ `ephPriv` ngay sau khi niêm phong xong → từ đó trở đi chỉ duy nhất chủ kho giữ `privKey` trong `<id>.zkv` mới tính lại được `ECDH(privKey, ephPub) === sharedSecret` để mở phong bì `0x07`.

---

## 6. Thuật toán So sánh văn bản LCS DP + Myers & Inline Token Diff (`src/diff.js`)

### Bài toán & Ý tưởng
Khi xem lại lịch sử chỉnh sửa của một tệp `.txt` hoặc mã nguồn, người dùng cần nhìn ngay ra dòng nào thêm/xoá, chữ nào bị sửa trong một dòng, và mức độ giống nhau bao nhiêu %. Nếu hai tệp dài hàng nghìn dòng mà luôn dùng ma trận quy hoạch động cổ điển $O(N \times M)$, trình duyệt có thể tốn hàng trăm MB RAM; vì vậy `src/diff.js` phối hợp hai thuật toán theo quy mô dữ liệu.

### Quy trình xử lý của `ZKDiff.diffLines(oldText, newText)`
1. **Cắt tỉa đầu/đuôi trong `O(min(N, M))`:** Bỏ qua các dòng giống hệt nhau ở đầu tệp và cuối tệp để thu gọn phần khác biệt lõi `(midA, midB)`.
2. **Chọn bộ giải tự động theo ngưỡng kích thước:**
   - **LCS Dynamic Programming (`computeLcsOpsDP`):** Khi `|midA| × |midB| <= MAX_DP_CELLS (2.500.000 ô)`, dùng mảng phẳng `Int32Array` tính bảng quy hoạch động **Longest Common Subsequence** (*Chuỗi con chung dài nhất*) cho kết quả tối ưu tuyệt đối.
   - **Myers Shortest Edit Script (`computeMyersOps`):** Khi vượt ngưỡng `2.500.000` ô, tự động chuyển sang thuật toán **Myers `O((N+M)D)`** (với `D` là số bước sửa tối thiểu, giới hạn `MAX_MYERS_D = 2000`), chỉ lưu đường biên thay vì toàn bảng vuông.
3. **Inline Token Diff (`diffLineTokens`) & Hệ số tương đồng:**
   - Với các cặp dòng `del` + `add` kề nhau (gọi là `replace`), hàm `tokenizeLine()` tách chính xác từng từ tiếng Việt có dấu, khoảng trắng và dấu câu rồi chạy LCS mức từ để tô nổi bật đúng chữ đã sửa bên trong dòng.
   - Tính phần trăm tương đồng theo công thức Dice–LCS: `similarity = (2 * unchanged) / (oldTotal + newTotal)`.

---

## 7. Thuật toán Tìm kiếm mờ tiếng Việt & Đề xuất Mở gần đây (`src/search.js`)

### 1. Tìm kiếm mờ tiếng Việt (`searchDriveNodes`)
Mọi thao tác tìm kiếm chạy hoàn toàn trên RAM trình duyệt qua 3 bước:
1. **Chuẩn hoá Unicode NFD (`normalizeVietnamese`, `buildNormalizedIndexMap`):** Tách ký tự tiếng Việt có dấu theo chuẩn NFD, xoá dấu thanh, đổi `đ/Đ → d`, đồng thời xây dựng **bảng ánh xạ vị trí ngược về chuỗi gốc** để khi tìm không dấu `"do an"` vẫn tô sáng (`<mark class="search-hit">`) chuẩn xác từng chữ trên `"Đồ án 2026"`.
2. **Chấm điểm đa tầng (kết hợp nhiều từ khoá theo phép AND):**
   - Khớp chính xác (`100` điểm) → Khớp tiền tố (`88`) → Khớp chuỗi con (`74–80`).
   - **Khoảng cách Damerau–Levenshtein (`damerauLevenshtein`):** Cho phép khớp dù gõ thừa, thiếu, sai 1 ký tự hoặc **đổi chỗ 2 chữ kề nhau** (cho phép khoảng cách `1` với từ 4–6 ký tự và `2` với từ ≥ 7 ký tự — ví dụ gõ `"kehocah"` vẫn khớp `"ke-hoach.txt"`).
   - **Subsequence Fuzzy (`matchSubsequence`):** Khớp chữ cái theo thứ tự nhưng không cần đứng cạnh nhau (kiểu `Ctrl+P`, cộng thưởng khi trùng chữ cái đầu từ).
3. **Lọc loại tệp & theo đường dẫn cha:** Hỗ trợ lọc theo chip (`folder`, `text`, `image`, `pdf`, `other`) và ghép điểm nếu từ khoá khớp tên thư mục mẹ.

### 2. Đề xuất Mở gần đây — Exponential Time-Decay Frecency (`rankRecentlyOpened`)
Thay vì chỉ xếp theo "mở gần nhất" (rất dễ trôi mất tệp quan trọng dùng hằng ngày) hay "mở nhiều nhất" (tệp cũ từ tháng trước mãi đứng đầu), `rankRecentlyOpened()` kết hợp cả **tần suất (`openCount`)** lẫn **độ suy giảm theo thời gian (bán rã hàm mũ)**:

```text
openScore = (70 + 25 * log2(1 + openCount)) * 2^(-t_open / 6 giờ)
editScore =  30 * 2^(-t_edit / 7 ngày)
score     = openScore + editScore
```

> **Giải thích trực quan:** Mỗi `6 giờ` trôi qua không mở lại, điểm lượt mở giảm đi một nửa; mỗi `7 ngày` không sửa, điểm chỉnh sửa giảm một nửa. Nhờ vậy tệp bạn mở 10 lần hôm nay luôn nổi bật hơn tệp mới bấm nhầm 1 lần. Toàn bộ `recentAccess[]` (tối đa `20` mục) được lưu kín trong `<id>.zkv` bằng cơ chế **Piggyback Sync** *(ghép ké khi lưu kho, hoặc tự đồng bộ ngầm sau 10 giây / khi bấm Đóng kho — 0 byte trong `localStorage`)*.

---

## 8. Đóng gói `.zip` Truyền luồng (`src/zip.js`) & Ký `AWS4-HMAC-SHA256` (`src/s3.js`)

### 1. Streaming ZIP trên trình duyệt (`src/zip.js` — 522 dòng)
- **Không tốn RAM khi nén thư mục lớn:** `createStreamingZipWriter()` ghi thẳng xuống `WritableStream` theo chuẩn PKWARE `.ZIP` bằng phương thức `STORE` (0 = không nén CPU vì tệp ảnh/PDF/video hay bản mã phần lớn đã nén sẵn), bật bit cờ **UTF-8 (`0x0800`)** cho tên tiếng Việt và **Data Descriptor (`0x0008`)** để không cần biết trước mã kiểm lỗi hay kích thước trước khi đẩy từng khối 4 MB qua.
- **CRC-32 chuẩn IEEE 802.3 (`crc32Update`):** Tính kiểm tổng cuốn chiếu ngay trong khi từng mảnh 4 MB đi qua, sau đó ghi `ZIP64` mở rộng nếu tổng kích thước hoặc số mục vượt ngưỡng 32-bit (`4 GB`).
- **Phục vụ cả tải 1 thư mục lẫn chọn nhiều mục:** `collectFolderEntries()` giữ nguyên cả **thư mục con rỗng**; `collectSelectedEntries()` tự khử trùng nếu người dùng vừa chọn thư mục mẹ vừa chọn thư mục con bên trong, đồng thời đổi tên hậu tố nếu hai tệp khác nhánh trùng tên ở cấp gốc; mọi đường dẫn đều qua `normalizeZipPath()` chặn `../`.

### 2. Client S3 thuần Node.js (`src/s3.js` — 222 dòng)
Thay vì kéo thêm hàng chục MB `aws-sdk`, `src/s3.js` tự cài đặt trọn vẹn chuẩn ký **AWS Signature Version 4**:
1. Băm nội dung gửi đi bằng `SHA-256` (`x-amz-content-sha256`).
2. Dựng *Canonical Request* (phương thức, URI chuẩn hoá RFC 3986, các header đã sắp xếp) rồi băm tạo chuỗi cần ký *StringToSign*.
3. Dẫn xuất khoá ký 4 bậc bằng `HMAC-SHA256`: `SecretKey` → `kDate` → `kRegion` → `kService ("s3")` → `kSigning ("aws4_request")`, ký lấy chữ ký hex đặt vào header `Authorization`.
4. Mọi yêu cầu mạng đều gắn bộ ngắt tự động `AbortSignal.timeout(S3_TIMEOUT_MS)` (mặc định 30 giây). Cung cấp thêm `headBucket()` cho `/api/ready` và `validateProductionS3Config()` chặn khởi động với credential mặc định (`minioadmin` / secret `< 8` ký tự) khi `NODE_ENV=production`.

---

## 9. Gói Sổ kho cục bộ (`VERSION_LOCAL_KEYRING = 0x09`) & Framed Request Body

### 1. Local Keyring (`0x09` — chỉ lưu cục bộ trên trình duyệt khi Opt-in)
Cho phép người dùng chủ động lưu tối đa `50` kho (`MAX_KEYRING_ENTRIES = 50`, tự khử trùng theo `key`) tại `localStorage['zkv_local_keyring_v1']` mà **không gửi bất kỳ dữ liệu nào lên server**:
- **Chế độ PIN (`mode: "pin"`):** Dùng **PBKDF2-HMAC-SHA256** với mặc định **`310.000` vòng lặp** (giới hạn chấp nhận `10.000`–`2.000.000`) và `salt` ngẫu nhiên `16` byte sinh khoá AES-256-GCM.
- **Chế độ Khoá thiết bị (`mode: "webauthn-prf"`):** Dùng đầu ra **WebAuthn PRF** (sinh trắc/PIN phần cứng) đi qua **HKDF-SHA256** (`salt` `32` byte, `info = "zkv1/keyring/prf"`) sinh khoá AES-256-GCM.
- **Chống replay chéo chế độ:** Dữ liệu nhị phân `dataB64u` có cấu trúc `[0x09 | IV 12B | Ciphertext JSON { v: 1, entries } | Tag 16B]` và gắn `AAD = 0x09 ‖ "zkv1/keyring/pin"` hoặc `"zkv1/keyring/webauthn-prf"`.

### 2. Định dạng Framed Request Body (`application/vnd.zkv.framed+octet-stream`)
Khi kho chứa nhiều tệp và phiên bản (tới `2.000` tệp), gửi danh sách `blobIds` trên HTTP Header sẽ vượt ngưỡng `8–16 KB` (`HTTP 431`). Định dạng Framed đưa metadata vào đầu thân yêu cầu:
```text
[4 byte uint32_be = metaLen] ‖ [UTF-8 JSON {"blobIds":["<32hex>",...]} (≤ 256 KB)] ‖ [Gói nhị phân 0x05 hoặc 0x06]
```
Hàm `packFramedManifest()` (`public/app.js`) đóng khung và `unpackManifestPayload()` (`src/server.js`) tách ra kiểm chứng `blobId` trước khi lưu riêng phần `0x05`/`0x06` lên S3.

---

## Chú thích nhanh thuật ngữ dùng trong bài

- **HKDF-SHA256 & Domain Separation:** Dẫn xuất nhiều khoá con độc lập toán học từ 1 khoá gốc bằng cách đổi chuỗi nhãn `info`.
- **Nonce / IV, AAD & GCM Tag:** Bộ 3 thành phần đảm bảo tính duy nhất và tính toàn vẹn của mỗi gói AES-256-GCM.
- **ECIES ECDH P-256 & Ephemeral Key:** Giao thức mật mã bất đối xứng tạo khoá chung dùng 1 lần để gửi ẩn danh vào Drop Box (`0x07`).
- **LCS DP & Myers Diff:** Hai thuật toán tìm khác biệt văn bản tối ưu theo kích thước tệp.
- **Unicode NFD & Damerau–Levenshtein:** Kỹ thuật bỏ dấu giữ đúng vị trí highlight và đo sai số gõ phím tiếng Việt.
- **Frecency & Piggyback Sync:** Xếp hạng mở gần đây kết hợp tần suất + độ mới và lưu ké không cần gửi request thừa.
- **Streaming ZIP & CRC-32 IEEE 802.3:** Đóng gói tệp `.zip` từng khúc ra thẳng ổ đĩa kèm mã kiểm lỗi chuẩn.

👉 Tra cứu giải thích chi tiết hơn tại [00 — Từ điển Thuật ngữ](./00-tu-dien-thuat-ngu.md).
