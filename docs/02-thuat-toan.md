# 02 — Thuật toán Mật mã & Cây Thư mục

Tài liệu này trình bày chi tiết toàn bộ cơ chế mật mã của **ZK-Vault Drive**: từ dẫn xuất khoá HKDF-SHA256 đến 3 định dạng gói nhị phân chuẩn của hệ thống (`0x04`, `0x05` và `0x06`).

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
      "createdAt": 1763513020000,
      "updatedAt": 1763513020000
    }
  ]
}
```

### Các thuật toán kiểm chứng cây thư mục
1. **`sanitizeNodeName()`:** Đảm bảo tên dài `1..255` ký tự, cấm `/`, `\`, `\0`, `.`, `..`.
2. **`validateDriveNodes()`:** Kiểm tra không trùng `id`, mọi `parentId` trỏ về `"root"` hoặc một `folder` hợp lệ, và chạy **Cycle Detection** chặn vòng lặp cha-con (`A → B → A`).
3. **`collectSubtreeIds()`:** Duyệt DFS gom toàn bộ con/cháu của một thư mục phục vụ xoá đệ quy cả nhánh và lọc thư mục đích hợp lệ khi di chuyển.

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
  - Với `kind: "folder"`: hàm `buildFolderShareSubtree()` trích xuất nhánh con (đưa `parentId` cấp 1 về `"root"`), gói thành JSON `nodes[]` bên trong `0x06`; người nhận tải từng khối bằng `GET /api/share/chunk?blobId=<32hex>&index=<n>` (server đối chiếu bảng `share_blobs`).
- **Tự động đồng bộ thư mục chia sẻ (Live Sync):** `<id>.zkv` (`0x05`) lưu kèm mảng `folderShares: [{ shareId, folderId, shareKey }]` được mã hoá kín. Khi chủ kho tải thêm tệp, sửa `.txt`, đổi tên hay xoá mục bên trong thư mục đang chia sẻ, trình duyệt tự động mã hoá lại gói `0x06` mới bằng `shareKey` đó và gọi `PUT /api/share` để giữ nguyên URL `#s=...` cũ.
