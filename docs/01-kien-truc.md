# 01 — Kiến trúc

## Ba thành phần

```
┌───────────────────────────┐        ┌────────────────────────────────────┐
│  TRÌNH DUYỆT              │        │  SERVER (Node.js)                  │
│                           │  HTTPS │                                    │
│  public/index.html        │◄──────►│  src/server.js                     │
│  public/app.js            │        │  ├─ POST/GET/PUT/DELETE /api/secret│
│  src/crypto.js  ──────────┤        │  ├─ PUT/GET /api/secret/chunk      │
│  src/keycode.js           │        │  ├─ GET     /api/secret/chunks     │
│                           │        │  ├─ GET     /api/health            │
│  sinh key, cắt khối 4 MB, │        │  └─ file tĩnh                      │
│  mã hoá & giải mã v1..v4  │        │                                    │
│  (text + tệp lớn ≤ 2 GB)  │        │  SQLite: data/vault.db             │
└───────────────────────────┘        │   ├─ secrets (id, created, expires)│
                                     │   └─ secret_chunks (chỉ số khối)   │
                                     │  MinIO S3: src/s3.js (AWS SigV4)   │
                                     │   ├─ <id>.zkv (gói đơn / Manifest) │
                                     │   └─ <id>/<blobId>/<i>.part        │
                                     └────────────────────────────────────┘
```

Điểm cốt lõi: **không có thành phần nào ở giữa biết nội dung**. Server là một cái tủ có
khoá số, chỉ giữ hộp đã niêm phong và trả lại đúng cái hộp đó cho ai trình đúng "vé".

---

## Vì sao tệp lớn phải tách thành Manifest (`<id>.zkv`) và các khối `.part`?

Nếu nhồi cả một tệp 1 GB vào một lần gọi `AES-256-GCM` duy nhất (như gói v2 cũ):
1. Trình duyệt phải đọc toàn bộ 1 GB vào `ArrayBuffer` trên RAM → tràn bộ nhớ ngay lập tức.
2. Khi người nhận mới dán key chỉ để xem tên tệp hay dòng ghi chú, trình duyệt cũng buộc phải tải hết 1 GB.
3. Khi sửa lại vài chữ trong phần văn bản mà giữ nguyên tệp đính kèm, client lại phải upload lại từ đầu 1 GB.

Bằng cách tách thành **2 lớp** (gói Manifest `0x03` vài trăm byte + mảng các khối cố định `4 MB` mang định dạng `0x04`):
- **Không tràn RAM:** Trình duyệt dùng `file.slice(start, end)` chỉ đọc đúng `4 MB` từ đĩa mỗi nhịp, mã hoá xong đẩy đi ngay (tối đa 3 luồng song song ≈ 12 MB trên RAM).
- **Mở key tức thì (< 10 ms):** Dán key vào chỉ tải `<id>.zkv` vài trăm byte là thấy ngay văn bản, tên tệp, dung lượng và tổng số khối. Chỉ khi bấm **Tải tệp xuống** mới tải từng khối 4 MB.
- **Sửa văn bản 0ms upload lại tệp:** Nếu chỉ sửa dòng ghi chú mà giữ nguyên tệp 1 GB, trình duyệt chỉ mã hoá lại Manifest vài trăm byte trỏ về `blobId` cũ!

---

## Luồng gửi (Văn bản hoặc Tệp lớn chia khối)

```
Người gửi                                                  Server + MinIO S3
─────────────────────────────────────────────────────────────────────────────────
1. gõ đoạn text (≤ 200 từ) và/hoặc chọn tệp đính kèm (≤ 2 GB)
2. bấm "Mã hoá & lưu"
   ├─ sinh K = 32 byte ngẫu nhiên
   ├─ encKey  = HKDF(K, "zkv1/enc")
   ├─ authKey = HKDF(K, "zkv1/auth")
   └─ id      = SHA-256("zkv1/id" ‖ authKey)[0..15]

   [Nếu có tệp đính kèm — chế độ chia khối STREAM AEAD]
   ├─ sinh fileKey (32B), blobId (32 hex), noncePrefix (8B)
   ├─ cắt tệp bằng file.slice() theo từng khối 4 MB (i = 0 .. N-1):
   │    IV_i  = noncePrefix ‖ uint32_be(i)
   │    AAD_i = 0x04 ‖ blobId ‖ uint32_be(i) ‖ isLast
   │    PUT /api/secret/chunk?blobId=…&index=i (3 luồng song song)
   │                          ────────────────────► lưu <id>/<blobId>/<i>.part lên MinIO
   │                                                ghi metadata khối vào secret_chunks
   ├─ đóng gói Manifest v3 (0x03) bằng encKey:
   │    chứa { text, file: { name, type, size, blobId, fileKey, noncePrefix, chunkSize, totalChunks } }
   └─ POST /api/secret (kèm header X-ZKV-Blob-Id: <blobId>)
                              ────────────────────► kiểm tra đủ liên tục các khối 0..N-1
                                                    PUT <id>.zkv lên MinIO S3
                                                    ghi secrets & đồng bộ hạn TTL cho các khối
                              ◄──────────────────── { ok, id, size, manifestSize, chunkBytes, expiresAt }
3. hiện key ZKV1-… cho người dùng
```

*(Nếu chỉ gửi văn bản không kèm tệp, client dùng thẳng gói v1 `0x01` trong một request `POST /api/secret` duy nhất như trước).*

---

## Luồng nhận & Tải tệp theo yêu cầu

```
Người nhận                                                 Server + MinIO S3
─────────────────────────────────────────────────────────────────────────────────
1. dán key ZKV1-… vào ô
   ├─ giải Base64URL, đòi đúng 43 ký tự
   ├─ authKey = HKDF(K, "zkv1/auth")
   └─ GET /api/secret, Bearer authKey
                              ────────────────────► tìm metadata trong SQLite, kiểm hạn
                              ◄──────────────────── trả <id>.zkv (chỉ vài trăm byte nếu là Manifest v3)
2. giải mã gói <id>.zkv bằng encKey:
   └─ hiện ngay văn bản gốc + thẻ thông tin tệp (tên, kích thước, số khối)

3. khi người dùng bấm "Tải tệp xuống":
   ├─ tải theo cửa sổ trượt (4 khối song song):
   │    GET /api/secret/chunk?blobId=…&index=i
   ├─ decryptChunk(): xác thực thẻ GCM với fileKey + IV_i + AAD_i (chống tráo thứ tự & cắt cụt)
   ├─ bọc ngay từng khối giải mã vào Browser Blob Storage (giải phóng Uint8Array khỏi V8 Heap)
   └─ ghép các Blob con thành tệp gốc và lưu xuống máy người dùng
```

---

## Luồng sửa (giữ nguyên key, dọn rác nguyên tử)

1. Đã mở nội dung bằng key `ZKV1-…` → bấm **Sửa nội dung**.
2. Có 3 trường hợp khi bấm **Lưu thay đổi**:
   - **Chỉ sửa văn bản, giữ nguyên tệp chia khối đang có:** Client **không tải lại** bất kỳ khối 4 MB nào — chỉ mã hoá lại Manifest v3 với IV mới trỏ về `blobId` hiện tại rồi gửi `PUT /api/secret` kèm `X-ZKV-Blob-Id`.
   - **Đổi sang tệp mới:** Client cắt tệp mới thành các khối 4 MB đẩy lên `newBlobId`, sau đó gửi `PUT /api/secret` kèm `X-ZKV-Blob-Id: <newBlobId>`. Server tự động **xoá sạch toàn bộ khối `.part` của `blobId` cũ** trên cả SQLite và MinIO! (Nếu đang upload tệp mới mà đứt mạng, tệp cũ vẫn nguyên vẹn 100%).
   - **Gỡ tệp đính kèm (chỉ giữ văn bản):** Client gửi gói v1 `0x01` không kèm `X-ZKV-Blob-Id` → Server tự động xoá sạch mọi khối `.part` cũ của bản ghi đó.

---

## Luồng xoá & Tự động dọn rác

- **Xoá chủ động (`DELETE /api/secret`):** Server xoá `<id>.zkv`, truy vấn bảng `secret_chunks` để xoá toàn bộ `<id>/<blobId>/<i>.part` trên MinIO S3 và xoá sạch bản ghi trong cả 2 bảng SQLite.
- **Tự dọn định kỳ (`sweepExpired` — mỗi 10 phút):**
  1. Xoá mọi bản ghi hết hạn 7 ngày trong `secrets` kèm tất cả các khối `.part` liên quan.
  2. Quét riêng bảng `secret_chunks` để xoá cả các **khối mồ côi** (trường hợp người gửi đang upload dở chừng vài chục khối rồi tắt máy luôn không bao giờ gọi `POST /api/secret`).

---

## Ai giữ gì

| Giá trị | Ai tạo | Client có | Server có | Có trong SQLite / MinIO |
|---|---|---|---|---|
| `K` (key người dùng) | client | ✅ (trong RAM) | ❌ | ❌ |
| `encKey` (mã hoá gói chính / Manifest) | client | ✅ | ❌ | ❌ |
| `fileKey` (mã hoá từng khối 4 MB của tệp) | client | ✅ (nằm trong Manifest mã hoá) | ❌ | ❌ (chỉ nằm bên trong bản mã `<id>.zkv`) |
| `authKey` | client | ✅ | ✅ (qua header) | ❌ (chỉ lưu hash `id`) |
| `id` = SHA-256("zkv1/id"‖authKey)[0..15] | cả hai tính độc lập | ✅ | ✅ | ✅ (`secrets.id`, tiền tố trên MinIO) |
| `blobId` (32 hex ngẫu nhiên cho tệp) | client | ✅ | ✅ | ✅ (`secret_chunks.blob_id`, đường dẫn `.part`) |
| Bản mã Manifest (`<id>.zkv`) & khối (`.part`) | client | ✅ | ✅ | ✅ (trên MinIO S3) |
| Văn bản gốc, tên tệp, MIME, dữ liệu tệp | client | chỉ khi giải mã | ❌ | ❌ |

---

## Những quyết định thiết kế và lý do

| Quyết định | Vì sao |
|---|---|
| Mã hoá ở client, không ở server | Server giữ khoá thì không còn zero-knowledge; một lần lộ DB/MinIO là lộ tất |
| Đánh số chỉ mục khối (`0..N-1`) + móc xích AAD thay vì Danh sách liên kết (Linked List) | Cho phép tải/upload song song đa luồng và đọc ngẫu nhiên `O(1)` mà vẫn chống tráo thứ tự và chống cắt cụt chặt chẽ bằng toán học |
| Mỗi tệp có `fileKey` + `blobId` riêng lưu trong Manifest | Mở đường cho kiến trúc nhiều tệp/thư mục (1 key = 1 kho chứa nhiều tệp), sửa text không cần upload lại tệp lớn, đổi tệp mới đảm bảo tính nguyên tử |
| Giữ nguyên bảng `secrets` 3 cột, tách bảng `secret_chunks` | Hoàn toàn tương thích ngược với dữ liệu v1/v2 cũ; SQLite chỉ lưu chỉ số và kích thước khối để kiểm soát hạn mức 2 GB và dọn rác |
