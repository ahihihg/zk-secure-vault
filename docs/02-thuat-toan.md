# 02 — Thuật toán Mật mã & Cây Thư mục

Tài liệu này trình bày chi tiết toàn bộ cơ chế mật mã và thuật toán xử lý của **ZK-Vault Drive**: từ dẫn xuất khoá HKDF-SHA256, 5 định dạng gói nhị phân (`0x04`, `0x05`, `0x06`, `0x07`, `0x08`) đến thuật toán So sánh khác biệt LCS/Myers Diff, Tìm kiếm mờ Damerau–Levenshtein và Xếp hạng Mở gần đây (Frecency).

## 1. Dẫn xuất khoá từ Master Key `K` (HKDF-SHA256)

```
Master Key K (32 byte ngẫu nhiên từ CSPRNG — hiển thị dạng ZKV1-<43 ký tự Base64URL>)
 │
 ├── HKDF-SHA256(K, salt=∅, info="zkv1/enc",  L=32) ──► encKey  (chỉ ở trình duyệt, mã hoá <id>.zkv)
 ├── HKDF-SHA256(K, salt=∅, info="zkv1/auth", L=32) ──► authKey (gửi trong Authorization: Bearer …)
 └── SHA-256("zkv1/id" ‖ authKey)[0..15]            ──► id      (32 ký tự hex định danh kho trên Server)
```

- Vì `info` khác nhau trong pha Expand của HKDF, hai khoá `encKey` và `authKey` độc lập toán học: server nhận `authKey` nhưng không có cách nào suy ra `encKey` hay `K`.
- Server luôn **tự tính lại `id` từ `authKey`**, không nhận `id` từ client → kẻ tấn công không thể ghi đè kho của người khác.

---

## 2. Gói Khối dữ liệu `.part` (`VERSION_CHUNK_PART = 0x04` — STREAM AEAD)

Mọi tệp tin trong kho đều được cắt thành các lát cắt cố định `chunkSize = 4 MB` (`4.194.304 byte`). Tổng số khối là `totalChunks = max(1, ceil(size / chunkSize))` *(tệp rỗng 0 byte vẫn tạo đúng 1 khối xác thực)*.

Khi tạo tệp mới (hoặc lưu bản cập nhật của tệp `.txt`), hàm `createFileCipher()` sinh mới hoàn toàn:
- `fileKey` (`32 byte`): khoá AES-256-GCM riêng của tệp.
- `blobId` (`16 byte` → `32 ký tự hex`): tên thư mục phẳng trên S3 (`<id>/<blobId>/<i>.part`).
- `noncePrefix` (`8 byte`): tiền tố cố định của tệp dùng ghép thành Nonce 12 byte.

Với khối thứ `i` (`0 <= i < totalChunks`), đặt `isLast = (i === totalChunks - 1)`:

### Công thức Nonce 12 byte (`IV_i`)
```
+------------------------+---------------------------+
| noncePrefix (8 byte)   | uint32_be(i) (4 byte)     |  = 12 byte (96 bit)
+------------------------+---------------------------+
```
8 byte ngẫu nhiên ghép với bộ đếm chỉ số 32-bit Big-Endian đảm bảo **không bao giờ trùng lặp IV** giữa các khối của cùng tệp (hỗ trợ tối đa $2^{32}$ khối × 4 MB = **16 TB / tệp**).

### Công thức Móc xích xác thực 38 byte (`AAD_i`)
```
+--------+------------------------+--------------------+--------------------+
| 0x04   | ASCII(blobId) (32 B)   | uint32_be(i) (4 B) | isLast (0x00|0x01) | = 38 byte
+--------+------------------------+--------------------+--------------------+
```
- **Chống đảo thứ tự khối:** Đổi chỗ `0.part` và `1.part` → sai `uint32_be(i)` → thẻ GCM báo `AUTH_FAILED`.
- **Chống cắt cụt khối cuối:** Xoá khối cuối trên S3 → khối kế cuối có `isLast = 0x00` không thể giả làm `0x01` (đồng thời lệch `totalChunks` trong Manifest) → `AUTH_FAILED` & `TRUNCATED_STREAM`.
- **Chống ghép tráo khối giữa hai tệp:** Lệch cả `fileKey` lẫn `blobId` → `AUTH_FAILED`.

### Định dạng nhị phân lưu trên S3
```
[0x04 (1 byte)] ‖ [Ciphertext của lát cắt (≤ 4 MB)] ‖ [GCM Tag (16 byte)]
```
Tổng chi phí tăng thêm chỉ **17 byte** cho mỗi khối 4 MB, đồng thời hỗ trợ tải đa luồng và truy cập ngẫu nhiên `O(1)`.

---

## 3. Gói Bản đồ Kho (`VERSION_DRIVE = 0x05` — Drive Manifest)

Bản đồ toàn bộ cây thư mục của kho được lưu trong một JSON duy nhất, mã hoá bằng `encKey` với `IV` 12 byte ngẫu nhiên mới mỗi lần lưu và `AAD = [0x05]`:

```
[0x05 (1 byte)] ‖ [IV ngẫu nhiên (12 byte)] ‖ [Ciphertext JSON] ‖ [GCM Tag (16 byte)]
```

### Cấu trúc JSON bên trong gói `0x05`
```json
{
  "schema": 1,
  "updatedAt": 1763513021000,
  "nodes": [
    {
      "id": "f_8a12bc90de114501",
      "type": "folder",
      "parentId": "root",
      "name": "Công việc",
      "createdAt": 1763513000000,
      "updatedAt": 1763513000000
    },
    {
      "id": "f_3c99ef01ab227788",
      "type": "folder",
      "parentId": "f_8a12bc90de114501",
      "name": "Dự án 2026",
      "createdAt": 1763513010000,
      "updatedAt": 1763513010000
    },
    {
      "id": "n_55df1099aa33cc44",
      "type": "file",
      "parentId": "f_3c99ef01ab227788",
      "name": "ke-hoach.txt",
      "mime": "text/plain; charset=utf-8",
      "size": 128,
      "blobId": "8f3a9c1204e7b5d19a003ef812cd4490",
      "fileKey": "q7L9xM2n8vKpR4tW1zXcY6bN0mJqL3sH5gFdSaQwErT",
      "noncePrefix": "Yt8_1kLp9mA",
      "chunkSize": 4194304,
      "totalChunks": 1,
      "version": 2,
      "versions": [
        {
          "version": 1,
          "name": "ke-hoach.txt",
          "mime": "text/plain; charset=utf-8",
          "size": 96,
          "blobId": "1a2b3c4d5e6f708192a3b4c5d6e7f809",
          "fileKey": "…",
          "noncePrefix": "…",
          "chunkSize": 4194304,
          "totalChunks": 1,
          "savedAt": 1763512900000
        }
      ],
      "createdAt": 1763513020000,
      "updatedAt": 1763513020000
    }
  ],
  "recentAccess": [
    { "nodeId": "n_55df1099aa33cc44", "lastOpenedAt": 1763513050000, "openCount": 3 }
  ]
}
```

### Các thuật toán kiểm chứng cây thư mục & vòng đời phiên bản
1. **`sanitizeNodeName()`:** Đảm bảo tên dài `1..255` ký tự, cấm `/`, `\`, `\0`, `.`, `..`.
2. **`validateDriveNodes()`:** Kiểm tra không trùng `id`, mọi `parentId` trỏ về `"root"` hoặc một `folder` hợp lệ, chạy **Cycle Detection** chặn vòng lặp cha-con (`A → B → A`), đồng thời kiểm tra mảng `versions[]` (tối đa `MAX_FILE_VERSIONS = 10` bản cũ/tệp) và gom toàn bộ `blobId` của cả bản hiện tại lẫn các bản cũ vào `blobIds`.
3. **`collectSubtreeIds()`:** Duyệt DFS gom toàn bộ con/cháu của một thư mục phục vụ xoá đệ quy cả nhánh và lọc thư mục đích hợp lệ khi di chuyển.
4. **Vòng đời phiên bản (`pushFileVersionSnapshot`, `restoreFileVersion`, `deleteFileVersion`):**
   - Mỗi lần sửa tệp hoặc tải lên phiên bản mới, bản hiện tại được đóng gói thành snapshot đưa lên đầu `versions[]` (cắt tối đa 10 bản gần nhất).
   - `restoreFileVersion()` khôi phục **không phá huỷ**: đẩy bản hiện tại vào `versions[]`, đưa bản được chọn lên làm bản hiện tại với số phiên bản tăng tiếp và gỡ khỏi `versions[]` để không bao giờ trùng `blobId`.
5. **`validateRecentAccess()`:** Kiểm chứng mảng `recentAccess[]`, tự động loại bỏ `nodeId` của tệp đã xoá, gộp trùng và giữ tối đa `MAX_RECENT_ACCESS = 20` mục mới nhất.

---

## 4. Gói Bản đồ Chia sẻ (`VERSION_SHARE = 0x06` — Read-Only Share Manifest)

Khi chủ kho chia sẻ riêng 1 tệp, trình duyệt sinh một khoá ngẫu nhiên độc lập `shareKey` (32 byte → 43 ký tự Base64URL đưa vào URL fragment `#s=<shareKey>`):

```
shareKey (32 byte ngẫu nhiên từ CSPRNG — đặt trong URL fragment #s=…, KHÔNG gửi lên server)
 │
 ├── HKDF-SHA256(shareKey, salt=∅, info="zkv1/share/enc",  L=32) ──► shareEncKey  (mã hoá gói 0x06)
 ├── HKDF-SHA256(shareKey, salt=∅, info="zkv1/share/auth", L=32) ──► shareAuthKey (Bearer cho /api/share*)
 └── SHA-256("zkv1/share/id" ‖ shareAuthKey)[0..15]              ──► shareId      (32 ký tự hex)
```

Gói `shares/<shareId>.zks` trên S3 có định dạng:
```
[0x06 (1 byte)] ‖ [IV ngẫu nhiên (12 byte)] ‖ [Ciphertext JSON (kind: "file" | "folder", mode: "ro")] ‖ [GCM Tag (16 byte)]
```
- **Tách miền tuyệt đối (Domain Separation):** Dùng chuỗi `info` riêng (`"zkv1/share/enc"`, `"zkv1/share/auth"`, `"zkv1/share/id"`) và `AAD = [0x06]` nên `shareKey` không bao giờ dùng được cho `/api/secret` và không giải mã được `<id>.zkv` hay bất kỳ tệp nào nằm ngoài phạm vi chia sẻ.
- **Không mã hoá lại dữ liệu gốc:**
  - Với `kind: "file"`: gói `0x06` chứa `(blobId, fileKey, noncePrefix, name, mime, size, chunkSize, totalChunks)` của đúng 1 tệp; người nhận tải khối qua `GET /api/share/chunk?index=<n>`.
  - Với `kind: "folder"`: hàm `buildFolderShareSubtree()` trích xuất nhánh con (đưa `parentId` cấp 1 về `"root"`, đồng thời loại bỏ hoàn toàn `version` và `versions[]` để người nhận chỉ thấy bản hiện tại), gói thành JSON `nodes[]` bên trong `0x06`; người nhận tải từng khối bằng `GET /api/share/chunk?blobId=<32hex>&index=<n>` (server đối chiếu bảng `share_blobs`).
- **Tự động đồng bộ thư mục chia sẻ (Live Sync):** `<id>.zkv` (`0x05`) lưu kèm mảng `folderShares: [{ shareId, folderId, shareKey }]` được mã hoá kín. Khi chủ kho tải thêm tệp, sửa `.txt`, đổi tên hay xoá mục bên trong thư mục đang chia sẻ, trình duyệt tự động mã hoá lại gói `0x06` mới bằng `shareKey` đó và gọi `PUT /api/share` để giữ nguyên URL `#s=...` cũ.

---

## 5. Hòm nhận tệp Zero-Knowledge (`VERSION_DROP_ENVELOPE = 0x07` & `VERSION_DROP_INFO = 0x08`)

Cho phép chủ kho tạo liên kết `#d=<dropToken>` (kèm alias `#drop=`) trỏ tới một thư mục đích. Người ngoài có link chỉ có thể mã hoá gửi tệp vào, không đọc được kho hay các tệp của người khác gửi trước đó.

1. **Tạo cặp khoá bất đối xứng ECDH P-256:** Chủ kho sinh `(pubKey, privKey)` — `privKey` (PKCS#8) lưu kín trong mảng `folderDrops` của `<id>.zkv` (`0x05`), còn `dropToken` dẫn xuất tách miền tương tự Share:
   - `HKDF-SHA256(dropToken, "zkv1/drop/info")` → mã hoá gói **Drop Info (`0x08`)** tại `drops/<dropId>.zkd` chứa `{ title, description, pubKey }`.
   - `HKDF-SHA256(dropToken, "zkv1/drop/auth")` → `dropAuthKey` (`Bearer` cho người gửi gọi `GET /api/drop`, `PUT /api/drop/chunk`, `POST /api/drop/submit`) và `dropId = SHA-256("zkv1/drop/id" ‖ dropAuthKey)[0..15]`.
2. **Gửi tệp bằng ECIES (`0x07`):** Với mỗi tệp gửi lên, trình duyệt người gửi mã hoá các khối `≤ 4 MB` (`0x04`) bằng `(fileKey, blobId, noncePrefix)` ngẫu nhiên, rồi sinh cặp khoá tạm ECDH P-256 `(ephPub, ephPriv)` để niêm phong phong bì `drops/<dropId>/items/<itemId>.zke`:
   ```
   [0x07 (1B)] ‖ [ephPub (65B)] ‖ [IV (12B)] ‖ [AES-GCM(tên tệp, fileKey, blobId, ghi chú)] ‖ [Tag (16B)]
   ```
   Trong đó `envelopeKey = HKDF-SHA256(ECDH(ephPriv, pubKey), salt = ephPub ‖ pubKey, info = "zkv1/drop/envelope")` và `AAD = 0x07 ‖ ephPub ‖ pubKey`.
3. **Chủ kho duyệt & nhập `O(1)`:** Khi mở kho, trình duyệt chủ kho dùng `privKey` giải mã từng phong bì `0x07`, gắn metadata tệp vào Drive Manifest (`PUT /api/secret` — không cần tải lại các khối `.part`), rồi xác nhận `DELETE /api/drop/item?itemId=...&keepBlob=1`. Nếu từ chối, server xoá sạch cả phong bì lẫn các khối `.part`.

---

## 5. Thuật toán So sánh văn bản LCS DP + Myers & Inline Token Diff (`src/diff.js`)

Khi người dùng mở **Lịch sử phiên bản** của tệp văn bản, trình duyệt giải mã hai phiên bản tại máy và chạy `ZKDiff.diffLines(oldText, newText)`:

1. **Cắt tiền tố / hậu tố giống nhau trong $O(\min(N, M))$:** Loại bỏ nhanh các dòng đầu/cuối không đổi trước khi đưa phần lõi `(midA, midB)` vào quy hoạch động.
2. **Hai chế độ tìm đường đi chỉnh sửa ngắn nhất:**
   - **LCS Dynamic Programming (`computeLcsOpsDP`):** Khi $|midA| \times |midB| \le 2.500.000$ ô, dùng mảng phẳng `Int32Array` tính chính xác bảng LCS theo độ phức tạp thời gian $O(|midA| \cdot |midB|)$.
   - **Myers Shortest Edit Script (`computeMyersOps`):** Khi vượt ngưỡng, tự động chuyển sang thuật toán Myers với độ phức tạp $O((|midA| + |midB|) \cdot D)$ ($D$ là khoảng cách chỉnh sửa tối thiểu, giới hạn `MAX_MYERS_D = 2000`).
3. **Inline Token Diff (`diffLineTokens`) & Side-by-Side:**
   - Gom các khối `del` và `add` kề nhau thành từng cặp `replace`, tách token Unicode tiếng Việt (`tokenizeLine`), chạy LCS trên token để tô nổi bật đúng từ bị thêm/xoá bên trong dòng.
   - Tính tỷ lệ tương đồng theo hệ số Dice–LCS:
     $$\text{similarity} = \frac{2 \times \text{unchanged}}{\text{oldTotal} + \text{newTotal}}$$

---

## 6. Thuật toán Tìm kiếm mờ tiếng Việt & Damerau–Levenshtein (`src/search.js`)

Mọi thao tác tìm kiếm đều chạy 100% trong RAM trình duyệt thông qua `ZKSearch.searchDriveNodes()`:

1. **Chuẩn hoá Unicode NFD & ánh xạ vị trí gốc (`normalizeVietnamese`, `buildNormalizedIndexMap`):** Chuyển `đ/Đ → d`, loại bỏ dấu thanh tiếng Việt và lưu bảng ánh xạ `[start, end]` về chuỗi gốc để tô `<mark class="search-hit">` đúng trên tên có dấu.
2. **Chấm điểm đa tầng theo từng từ khoá (AND logic):**
   - Khớp chính xác (`100`) → Khớp tiền tố (`88`) → Khớp chuỗi con (`74–80`).
   - **Optimal String Alignment / Damerau–Levenshtein (`damerauLevenshtein`):** Hỗ trợ chèn, xoá, thay thế và hoán vị 2 ký tự kề nhau (ngưỡng khoảng cách `1` với từ 4–6 ký tự, `2` với từ ≥ 7 ký tự, ví dụ `"kehocah"` vẫn khớp `"ke-hoach.txt"`).
   - **Subsequence Fuzzy (`matchSubsequence`):** Khớp chuỗi con không liên tiếp kiểu `Ctrl+P`, thưởng điểm cho đầu từ và chuỗi liên tiếp.
   - **Khớp đường dẫn / MIME:** Kết hợp tìm theo thư mục cha và bộ lọc loại (`folder`, `text`, `image`, `pdf`, `other`).

---

## 7. Thuật toán Đề xuất Mở gần đây — Exponential Time-Decay Frecency (`src/search.js`)

`ZKSearch.rankRecentlyOpened()` xếp hạng các tệp nên đề xuất ở khu vực **Mở gần đây** bằng điểm **Frecency**:

$$\text{openScore} = \left(70 + 25 \cdot \log_2(1 + \text{openCount})\right) \cdot e^{-\frac{\ln(2) \cdot \Delta t_{\text{open}}}{6\text{ giờ}}}$$

$$\text{editScore} = 30 \cdot e^{-\frac{\ln(2) \cdot \Delta t_{\text{edit}}}{7\text{ ngày}}}, \quad \text{score} = \text{openScore} + \text{editScore}$$

- Danh sách `recentAccess[]` (tối đa `20` mục) được lưu mã hoá kín ngay trong gói Drive Manifest `0x05` (`<id>.zkv`): gắn ké (Piggyback) khi lưu kho, và đồng bộ ngầm sau 10 giây hoặc ngay khi bấm **Đóng kho** khi người dùng chỉ đọc/mở tệp.
