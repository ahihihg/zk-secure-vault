# 02 — Thuật toán & Cấu trúc Gói tin (v1 → v5)

Tài liệu này giải thích chi tiết toàn bộ các lớp mật mã và cấu trúc dữ liệu giúp **một key 32 byte duy nhất** bảo vệ cả một kho lưu trữ nhiều tệp lớn và cây thư mục lồng nhau.

## Bức tranh dẫn xuất khoá

```
Master Key K (32 byte ngẫu nhiên — hiển thị cho người dùng dạng ZKV1-…)
 │
 ├── HKDF-SHA256(K, "zkv1/enc")  ──► encKey (32B)  ──► Mã hoá gói chính <id>.zkv (v1, v2, v3, v5)
 ├── HKDF-SHA256(K, "zkv1/auth") ──► authKey (32B) ──► Gửi trong header Authorization: Bearer …
 └── SHA-256("zkv1/id" ‖ authKey)[0..15] ──► id    ──► Khoá chính 32 ký tự hex trên Server

Bên trong gói Drive Manifest v5 (<id>.zkv):
 ├── Mảng cây thư mục `nodes` (folder & file lồng nhau qua `parentId`)
 └── Mỗi tệp giữ bộ khoá độc lập:
      fileKey (32B ngẫu nhiên) + blobId (32 hex) + noncePrefix (8B)
       └── AES-256-GCM(fileKey, IV_i, AAD_i) ──► Mã hoá từng khối 4 MB: <id>/<blobId>/<i>.part (v4)
```

---

## Tổng quan 5 phiên bản định dạng gói của ZK-Vault

Byte đầu tiên của mọi gói nhị phân luôn cho biết chính xác phiên bản định dạng (đồng thời được đưa vào `AAD` của `AES-256-GCM` để không ai có thể sửa đổi byte phiên bản mà không làm hỏng thẻ xác thực 128-bit):

| Byte đầu | Hằng số | Nơi lưu trên MinIO | Mục đích |
|---|---|---|---|
| `0x01` | `VERSION` | `<id>.zkv` | Gói đơn chỉ chứa văn bản thuần |
| `0x02` | `VERSION_PAYLOAD` | `<id>.zkv` | Gói gộp văn bản + 1 tệp nhỏ (giữ tương thích ngược) |
| `0x03` | `VERSION_CHUNKED` | `<id>.zkv` | Manifest cho 1 tệp lớn chia khối |
| `0x04` | `VERSION_CHUNK_PART` | `<id>/<blobId>/<i>.part` | Một khối dữ liệu đã mã hoá (≤ 4 MB bản rõ) |
| `0x05` | `VERSION_DRIVE` | `<id>.zkv` | **Drive Manifest**: Bản đồ kho chứa ghi chú + nhiều tệp lớn + cây thư mục lồng nhau |

Khi mở key, hàm `decryptPayload(container, rootKey)` trong [src/crypto.js](../src/crypto.js) tự động nhận diện byte đầu (`0x01`, `0x02`, `0x03` hay `0x05`), nên mọi key cũ và mới đều hoạt động liền mạch.

---

## Chi tiết Phiên bản 4 (`0x04`): Mã hoá chia khối STREAM AEAD cho tệp lớn

Để tải lên/tải xuống tệp nặng hàng GB mà trình duyệt chỉ tốn vài chục MB RAM, mỗi tệp được cắt thành các khối cố định `chunkSize = 4 MB` (`4.194.304 byte`). Tổng số khối là `totalChunks = max(1, ceil(size / chunkSize))`.

Với khối thứ `i` (`0 <= i < totalChunks`), đặt `isLast = (i === totalChunks - 1)`:

### 1. Nonce 12 byte không bao giờ trùng (`IV_i`)
```
+------------------------+---------------------------+
| noncePrefix (8 byte)   | uint32_be(i) (4 byte)     |  = 12 byte (96 bit)
+------------------------+---------------------------+
```
8 byte đầu sinh ngẫu nhiên riêng cho tệp, 4 byte cuối là chỉ số khối `i` (Big-Endian). Hai khối khác nhau trong cùng một tệp **chắc chắn 100%** có IV khác nhau (hỗ trợ tối đa $2^{32}$ khối × 4 MB = 16 TB mỗi tệp).

### 2. Móc xích xác thực 38 byte (`AAD_i`)
```
+--------+------------------------+--------------------+--------------------+
| 0x04   | ASCII(blobId) (32 B)   | uint32_be(i) (4 B) | isLast (0x00|0x01) | = 38 byte
+--------+------------------------+--------------------+--------------------+
```
Nhờ đưa cả `blobId`, chỉ số `i` và cờ kết thúc `isLast` vào `AAD` của GCM:
- **Đảo thứ tự khối** (`0.part` ↔ `1.part`): lệch `i` → `AUTH_FAILED`.
- **Cắt cụt đuôi tệp** (xoá khối cuối trên MinIO): khối áp chót có `isLast = 0x00` không thể giả mạo thành `0x01` → `AUTH_FAILED`.
- **Tráo khối giữa hai tệp trong cùng kho**: khác `fileKey` và khác `blobId` → `AUTH_FAILED`.

### 3. Cấu trúc byte của gói `.part`
```
[0x04 (1 byte)] ‖ [ciphertext (≤ 4 MB)] ‖ [GCM tag (16 byte)]
```
Chỉ tốn thêm đúng **17 byte** cho mỗi khối 4 MB, đồng thời cho phép tải song song nhiều luồng và truy cập ngẫu nhiên bất kỳ khối nào trong thời gian `O(1)`.

---

## Chi tiết Phiên bản 5 (`0x05`): Cây thư mục lồng nhau (`VERSION_DRIVE`)

### 1. Biểu diễn cây thư mục bằng Danh sách kề (`parentId`)

Bên trong gói `<id>.zkv` phiên bản `0x05` (mã hoá bằng `encKey` với IV 12 byte ngẫu nhiên và `AAD = [0x05]`) là chuỗi JSON UTF-8 có cấu trúc:

```json
{
  "schema": 1,
  "text": "Ghi chú chung của kho",
  "updatedAt": 1763513021000,
  "nodes": [
    {
      "id": "f_8a12bc90de114501",
      "type": "folder",
      "parentId": "root",
      "name": "Tài liệu công ty",
      "createdAt": 1763513000000,
      "updatedAt": 1763513000000
    },
    {
      "id": "f_3c99ef01ab227788",
      "type": "folder",
      "parentId": "f_8a12bc90de114501",
      "name": "Hợp đồng 2026",
      "createdAt": 1763513010000,
      "updatedAt": 1763513010000
    },
    {
      "id": "n_55df1099aa33cc44",
      "type": "file",
      "parentId": "f_3c99ef01ab227788",
      "name": "hop-dong-chinh.pdf",
      "mime": "application/pdf",
      "size": 9437184,
      "blobId": "8f3a9c1204e7b5d19a003ef812cd4490",
      "fileKey": "q7L9xM2n8vKpR4tW1zXcY6bN0mJqL3sH5gFdSaQwErT",
      "noncePrefix": "Yt8_1kLp9mA",
      "chunkSize": 4194304,
      "totalChunks": 3,
      "createdAt": 1763513020000,
      "updatedAt": 1763513020000
    }
  ]
}
```

### 2. Bốn quy tắc bất biến được kiểm chứng tự động (`validateDriveNodes`)

Trước khi mã hoá và ngay sau khi giải mã gói `0x05`, hàm `validateDriveNodes()` kiểm tra nghiêm ngặt:
1. **Định danh duy nhất:** Mọi `id` không rỗng, khác `"root"` và không trùng nhau.
2. **Tên an toàn (`sanitizeNodeName`):** Dài `1..255` ký tự, cấm các ký tự thoát đường dẫn `/`, `\`, `\0`, `.` hoặc `..`.
3. **Cha-con hợp lệ & Chống chu trình (`CYCLE_DETECTED`):** Từ bất kỳ mục nào lần ngược theo `parentId` đều phải đi qua các node có `type === "folder"` và hội tụ về `"root"` mà không gặp vòng lặp (`A → B → A`).
4. **Nhất quán mật mã từng tệp:** Mọi node `file` phải có `totalChunks === countChunksForSize(size, chunkSize)`, `blobId` đúng 32 hex, `fileKey` đúng 32 byte và `noncePrefix` đúng 8 byte.

### 3. Thuật toán gom nhánh con đệ quy (`collectSubtreeIds`)

Khi người dùng xoá một thư mục cha (ví dụ xoá `"Tài liệu công ty"`) hoặc muốn di chuyển một thư mục sang vị trí mới:
- Hàm `collectSubtreeIds(nodes, targetId)` duyệt theo chiều sâu (DFS) trên bản đồ con để tìm tập hợp toàn bộ ID của `targetId` cùng tất cả thư mục con, cháu, chắt và tệp tin nằm bên trong.
- Khi **xoá**: loại bỏ toàn bộ tập hợp này khỏi `nodes` trong một lần cập nhật duy nhất.
- Khi **di chuyển**: loại bỏ toàn bộ tập hợp này khỏi danh sách thư mục đích cho phép, đảm bảo người dùng không bao giờ có thể kéo thư mục cha thả vào bên trong thư mục con của chính nó!
