# 02 — Thuật toán

Tài liệu này giải thích chính xác từng bước biến văn bản và tệp tin lớn thành bản mã cùng một key duy nhất, kèm **ví dụ số thật** để bạn đối chiếu.

## Bức tranh tổng thể

```
K (32 byte ngẫu nhiên — chính là key ZKV1-…)
 │
 ├── HKDF(K, "zkv1/enc")  ──► encKey  ──► AES-256-GCM ──► gói chính <id>.zkv (v1, v2 hoặc Manifest v3)
 ├── HKDF(K, "zkv1/auth") ──► authKey ──► gửi server (định danh người giữ key)
 └── SHA-256("zkv1/id" ‖ authKey)[0..15] ──► id ──► server dùng để tra cứu

Riêng với tệp lớn chia khối (Manifest v3):
 fileKey (32 byte ngẫu nhiên riêng cho tệp)
  └── AES-256-GCM(fileKey, IV_i, AAD_i) ──► từng khối 4 MB: <id>/<blobId>/<i>.part (v4)
```

## Bước 1 — Sinh key

```js
const K = crypto.getRandomValues(new Uint8Array(32));
```

`crypto.getRandomValues` lấy ngẫu nhiên từ CSPRNG của hệ điều hành (trên Windows là
`BCryptGenRandom`). 32 byte = 256 bit ($2^{256}$ khả năng).

> Không dùng `Math.random()`. Hàm đó là PRNG tất định, đoán được trạng thái.

## Bước 2 — Dẫn xuất ba giá trị bằng HKDF

Một key phải phục vụ hai mục đích khác nhau: **mã hoá** và **định danh với server**. HKDF-SHA256 tách ra các nhánh độc lập:

```
encKey  = HKDF-SHA256(ikm = K, salt = ∅, info = "zkv1/enc",  L = 32)
authKey = HKDF-SHA256(ikm = K, salt = ∅, info = "zkv1/auth", L = 32)
id      = SHA-256("zkv1/id" ‖ authKey)[0..15]
```

Vì `info` được đưa vào HMAC trong pha Expand, biết `authKey` không bao giờ cho phép tính ngược ra `encKey` hay `K`.

Mã nguồn: [src/crypto.js:181](../src/crypto.js#L181) — hàm `deriveKeys()`.

## Bước 3 — `id` để server tra cứu

```js
id = hex( SHA-256("zkv1/id" ‖ authKey)[0..15] )   // 16 byte -> 32 ký tự hex
```

- Server **tự tính lại `id`** từ `authKey` nhận được, không tin bất kỳ `id` nào do client truyền lên → kẻ xấu không thể ghi đè bản mã của người khác.
- `id` chỉ 128 bit, không đủ thông tin để dựng lại `authKey` 256 bit.

## Bước 4 — Mã hoá gói đơn bằng AES-256-GCM (v1 & v2)

```js
const iv = crypto.getRandomValues(new Uint8Array(12));
const sealed = await crypto.subtle.encrypt(
  { name: 'AES-GCM', iv, additionalData: Uint8Array.of(version), tagLength: 128 },
  encKey,
  plaintext
);
// sealed = bản mã ‖ tag 16 byte
```

### Phiên bản 1 (`0x01`) — Chỉ văn bản (`encryptText`)

```
 offset  kích thước        nội dung
 ──────  ──────────        ─────────────────────────────
   0         1             version = 0x01 (AAD = [0x01])
   1        12             IV (nonce ngẫu nhiên)
  13     n + 16            bản mã (n byte UTF-8) ‖ tag (16 byte)
```

### Phiên bản 2 (`0x02`) — Văn bản + Tệp nhỏ gộp chung (`encryptPayload`)

```
Plaintext v2:
+-------------------+----------------------------------------------------+---------------------+
| metaLen (4B BE)   | JSON UTF-8: { text, file: { name, type, size } }   | Bytes gốc của tệp   |
+-------------------+----------------------------------------------------+---------------------+
```
Được giữ lại đầy đủ trong `src/crypto.js` để đảm bảo **tương thích ngược 100%** với các bản mã v2 đã lưu trước đó.

---

## Bước 5 — Mã hoá tệp lớn chia khối theo chuẩn STREAM AEAD (v3 & v4)

Để mở rộng dung lượng tệp lên **hàng GB** mà không tràn RAM trình duyệt, hệ thống áp dụng thiết kế **STREAM Online Authenticated Encryption** (cùng nguyên lý với Google Tink `AES256_GCM_HKDF_4KB/1MB`, `age` và Cryptomator):

### Vì sao dùng Mảng chỉ mục + AAD thay vì Danh sách liên kết (Linked List)?

Nếu khối `i` chứa con trỏ tới khối `i+1` (Linked List):
- Phải giải mã xong khối `0` mới biết địa chỉ khối `1` → không thể tải đa luồng và không thể nhảy thẳng tới vị trí bất kỳ (`O(n)`).
- Khi upload từ đầu tệp đến cuối tệp, khối trước lại chưa biết hash/ID của khối sau.

Ngược lại, với **chỉ số khối cố định `i = 0, 1, ..., totalChunks - 1`** kết hợp **móc xích xác thực AAD**:
- Truy cập khối bất kỳ trong `O(1)`, upload/download nhiều luồng song song.
- Vẫn chống tráo đổi thứ tự và chống cắt cụt chặt chẽ bằng toán học nhờ cấu trúc IV + AAD dưới đây.

### 5.1. Sinh thông số mật mã riêng cho từng tệp (`createFileCipher`)

Mỗi khi gửi một tệp mới, trình duyệt sinh độc lập:
- `fileKey` (`32 byte` ngẫu nhiên): khoá AES-256-GCM riêng biệt chỉ dùng cho các khối của tệp này.
- `blobId` (`16 byte` ngẫu nhiên → `32 ký tự hex`): định danh thư mục chứa các khối trên MinIO (`<id>/<blobId>/<i>.part`).
- `noncePrefix` (`8 byte` ngẫu nhiên): tiền tố cố định của tệp để ghép thành nonce 12 byte.
- `chunkSize`: kích thước tối đa mỗi khối bản rõ, mặc định **4 MB** (`4.194.304 byte`).
- `totalChunks`: `max(1, ceil(fileSize / chunkSize))` *(tệp rỗng 0 byte vẫn có đúng 1 khối xác thực)*.

### 5.2. Định dạng gói khối dữ liệu `.part` — Phiên bản 4 (`0x04`)

Với khối thứ `i` (`0 <= i < totalChunks`), đặt `isLast = (i === totalChunks - 1)`:

1. **Nonce 12 byte (`IV_i`) — tuyệt đối không bao giờ trùng giữa các khối:**
   ```
   +------------------------+---------------------------+
   | noncePrefix (8 byte)   | uint32_be(i) (4 byte)     |  = 12 byte
   +------------------------+---------------------------+
   ```
   Bộ đếm 32-bit cho phép tới $2^{32}$ khối × 4 MB = **16 TB** cho một tệp mà không bao giờ lặp lại IV trên cùng `fileKey`.

2. **Dữ liệu xác thực kèm theo (`AAD_i` — 38 byte, không gửi trên mạng nhưng bắt buộc khớp khi giải mã):**
   ```
   +--------+------------------------+--------------------+--------------------+
   | 0x04   | ASCII(blobId) (32 B)   | uint32_be(i) (4 B) | isLast (0x00|0x01) | = 38 byte
   +--------+------------------------+--------------------+--------------------+
   ```
   - **Đổi chỗ khối `0` với khối `1`:** `uint32_be(i)` không khớp → thẻ GCM báo lỗi `AUTH_FAILED` ngay!
   - **Xoá bớt khối cuối (Truncation Attack):** khối kế cuối được niêm phong với `isLast = 0x00`, không thể giả làm khối kết thúc `isLast = 0x01` → báo lỗi `AUTH_FAILED` ngay!
   - **Tráo khối từ tệp khác sang:** lệch cả `fileKey` lẫn `blobId` trong AAD → báo lỗi `AUTH_FAILED`!

3. **Bytes lưu thực tế trên MinIO (`<id>/<blobId>/<i>.part`):**
   ```
    offset  kích thước        nội dung
    ──────  ──────────        ─────────────────────────────────────
      0         1             version = 0x04 (VERSION_CHUNK_PART)
      1     k + 16            ciphertext của khối (k ≤ 4 MB) ‖ tag GCM (16 B)
   ```
   Tổng chi phí dôi thêm (overhead) cho mỗi khối 4 MB chỉ vỏn vẹn **17 byte**!

### 5.3. Định dạng gói Manifest — Phiên bản 3 (`0x03`, lưu tại `<id>.zkv`)

Sau khi đẩy xong các khối `.part`, trình duyệt mã hoá JSON Manifest bằng `encKey` (với `IV` 12 byte ngẫu nhiên và `AAD = [0x03]`):

```json
{
  "text": "Ghi chú đi kèm tệp lớn",
  "file": {
    "name": "du-lieu-nghien-cuu.zip",
    "type": "application/zip",
    "size": 524288000,
    "blobId": "8f3a9c1204e7b5d19a003ef812cd4490",
    "fileKey": "q7L9xM2n...",
    "noncePrefix": "Yt8_1kLp...",
    "chunkSize": 4194304,
    "totalChunks": 125
  }
}
```

Khi giải mã, `decryptPayload()` đọc byte đầu tiên (`raw[0]`):
- `0x01` → giải mã văn bản v1.
- `0x02` → giải mã gói gộp v2.
- `0x03` → giải mã Manifest v3 (`decryptManifest()`), trả về metadata kèm cờ `chunked: true` để giao diện tải từng khối theo yêu cầu.

---

## Ví dụ số thật (gói v1 cơ sở)

Lấy `K` cố định là `00 01 02 … 1f` và văn bản `"Mã két sắt: 4821"` (20 byte UTF-8):

```
K      : 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
key    : ZKV1-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8

encKey : 1b0e366b948dee6ddb01b0fe49a8b78b8b02fa483ec48e9724b86737f18ec82c
authKey: 94dedb77a531cfb954f4313704da199f43f8683d92bdfadf74333bdd9114e6d8
id     : 110ceb4b4b5810c5fe78756e32c6f7a5

bản rõ : 4d c3 a3 20 6b c3 a9 74 20 73 e1 ba af 74 3a 20 34 38 32 31
```

Gói tin 49 byte (`1 + 12 + 20 + 16`):

```
01                                   version
a1 71 07 56 18 eb da 85 08 cc 41 04   IV (ngẫu nhiên cho lần mã hoá này)
15 6f c2 62 80 f2 4b df 1c b3 d1 22   bản mã (20 byte)
91 bb 21 8a 37 06 ef 6c
8d bf fe 86 53 c0 9d 3d 53 b8 7a 3b   tag (16 byte)
fc be bf 2e
```

## Bước 6 — Key người dùng nhìn thấy (`ZKV1-…`)

```
ZKV1-3q2F9mW0tYb8sKcVx1nQzR7pJdLh4gAeUoXiT6NyP5w
└──┘ └──────────── 43 ký tự Base64URL ────────────┘
tiền tố               32 byte = 256 bit
```

Dù tệp đính kèm nặng 1 KB hay 2 GB (500 khối), người dùng vẫn chỉ cầm **đúng một chuỗi key 48 ký tự duy nhất** này!

## Bước 7 — Ký request S3 bằng AWS Signature Version 4 (Server ↔ MinIO)

Mọi thao tác `HEAD` / `PUT` / `GET` / `DELETE` lên bucket cho cả `<id>.zkv` lẫn `<id>/<blobId>/<i>.part` đều được [src/s3.js](../src/s3.js#L57) ký bằng chuẩn **AWS4-HMAC-SHA256** thuần Node.js.
