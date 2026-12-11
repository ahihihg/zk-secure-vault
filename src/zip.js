/*!
 * zip.js — Bộ đóng gói ZIP truyền luồng (Streaming ZIP STORE + ZIP64) phía Client.
 *
 * Chạy được cả trong trình duyệt (`window.ZKZip`) và Node.js (`require('./zip.js')`).
 * Thiết kế tối ưu RAM: ghi thẳng từng lát cắt đã giải mã ra `WritableStream`
 * (`showSaveFilePicker().createWritable()`) thông qua Data Descriptor + CRC-32 luồng,
 * hỗ trợ đầy đủ tên tệp tiếng Việt UTF-8 và tệp/kho lưu trữ lớn hơn 4 GB (ZIP64).
 */
(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    } else {
        root.ZKZip = api;
    }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    const DRIVE_ROOT_ID = 'root';
    const UINT32_MAX_BIG = 0xffffffffn;
    const UINT16_MAX = 0xffff;

    const UTF8 = new TextEncoder();

    const CRC_TABLE = (() => {
        const table = new Uint32Array(256);
        for (let i = 0; i < 256; i++) {
            let c = i;
            for (let k = 0; k < 8; k++) {
                c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
            }
            table[i] = c >>> 0;
        }
        return table;
    })();

    function crc32Init() {
        return 0xffffffff;
    }

    function crc32Update(crc, input) {
        const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
        let c = crc >>> 0;
        for (let i = 0; i < bytes.length; i++) {
            c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
        }
        return c >>> 0;
    }

    function crc32Final(crc) {
        return (crc ^ 0xffffffff) >>> 0;
    }

    function crc32(input) {
        return crc32Final(crc32Update(crc32Init(), input));
    }

    function toDosDateTime(ms) {
        const d = new Date(Number.isFinite(Number(ms)) ? Number(ms) : Date.now());
        let year = d.getFullYear();
        let month = d.getMonth() + 1;
        let day = d.getDate();
        let hours = d.getHours();
        let mins = d.getMinutes();
        let secs = d.getSeconds();

        if (year < 1980) {
            year = 1980;
            month = 1;
            day = 1;
            hours = 0;
            mins = 0;
            secs = 0;
        } else if (year > 2107) {
            year = 2107;
        }

        const dosTime = ((hours & 0x1f) << 11) | ((mins & 0x3f) << 5) | ((secs >> 1) & 0x1f);
        const dosDate = (((year - 1980) & 0x7f) << 9) | ((month & 0x0f) << 5) | (day & 0x1f);
        return { dosTime, dosDate };
    }

    function normalizeZipPath(rawPath, isDir) {
        if (typeof rawPath !== 'string') {
            throw new Error('Đường dẫn mục trong tệp ZIP phải là chuỗi.');
        }
        if (rawPath.includes('\\') || rawPath.includes('\0')) {
            throw new Error('Đường dẫn ZIP chứa ký tự không hợp lệ.');
        }
        const segments = rawPath.split('/').filter((s) => s.length > 0);
        if (segments.length === 0) {
            throw new Error('Đường dẫn ZIP không được rỗng.');
        }
        for (const rawSeg of segments) {
            const seg = rawSeg.trim();
            if (!seg || seg === '.' || seg === '..') {
                throw new Error('Đường dẫn ZIP chứa đoạn tên không hợp lệ.');
            }
        }
        const clean = segments.map((s) => s.trim()).join('/');
        return isDir ? clean + '/' : clean;
    }

    function collectFolderEntries(nodes, rootFolderId, options) {
        const opts = options || {};
        const list = Array.isArray(nodes) ? nodes : [];
        const targetRoot = rootFolderId || DRIVE_ROOT_ID;

        const byParent = new Map();
        for (const n of list) {
            if (!n || (n.type !== 'folder' && n.type !== 'file')) continue;
            const p = n.parentId || DRIVE_ROOT_ID;
            if (!byParent.has(p)) byParent.set(p, []);
            byParent.get(p).push(n);
        }

        const sortSiblings = (items) => items.slice().sort((a, b) => {
            if (a.type !== b.type) return a.type === 'folder' ? -1 : 1;
            return String(a.name || '').localeCompare(String(b.name || ''), 'vi', { sensitivity: 'base' });
        });

        const entries = [];
        const visited = new Set([targetRoot]);

        function walk(parentId, prefix) {
            const children = sortSiblings(byParent.get(parentId) || []);
            for (const item of children) {
                const seg = normalizeZipPath(item.name, false);
                if (item.type === 'folder') {
                    if (visited.has(item.id)) continue;
                    visited.add(item.id);
                    const dirPath = prefix + seg + '/';
                    const subChildren = byParent.get(item.id) || [];
                    if (subChildren.length === 0) {
                        entries.push({
                            type: 'dir',
                            path: dirPath,
                            updatedAt: Number.isFinite(Number(item.updatedAt)) ? Number(item.updatedAt) : Date.now()
                        });
                    } else {
                        walk(item.id, dirPath);
                    }
                } else {
                    entries.push({
                        type: 'file',
                        path: prefix + seg,
                        node: item
                    });
                }
            }
        }

        walk(targetRoot, '');

        if (entries.length === 0 && opts.emptyRootName) {
            entries.push({
                type: 'dir',
                path: normalizeZipPath(opts.emptyRootName, true),
                updatedAt: Date.now()
            });
        }

        return entries;
    }

    function collectSelectedEntries(nodes, selectedIds) {
        const list = Array.isArray(nodes) ? nodes : [];
        const selectedSet = new Set(selectedIds || []);
        if (selectedSet.size === 0) return [];

        const byId = new Map();
        const byParent = new Map();
        for (const n of list) {
            if (!n || (n.type !== 'folder' && n.type !== 'file')) continue;
            byId.set(n.id, n);
            const p = n.parentId || DRIVE_ROOT_ID;
            if (!byParent.has(p)) byParent.set(p, []);
            byParent.get(p).push(n);
        }

        const topItems = [];
        for (const id of selectedSet) {
            const node = byId.get(id);
            if (!node) continue;
            let cursor = node.parentId || DRIVE_ROOT_ID;
            let hasSelectedAncestor = false;
            const guard = new Set([node.id]);
            while (cursor && cursor !== DRIVE_ROOT_ID && !guard.has(cursor)) {
                if (selectedSet.has(cursor)) {
                    hasSelectedAncestor = true;
                    break;
                }
                guard.add(cursor);
                const parentNode = byId.get(cursor);
                cursor = parentNode ? (parentNode.parentId || DRIVE_ROOT_ID) : DRIVE_ROOT_ID;
            }
            if (!hasSelectedAncestor) topItems.push(node);
        }

        topItems.sort((a, b) => {
            if (a.type !== b.type) return a.type === 'folder' ? -1 : 1;
            return String(a.name || '').localeCompare(String(b.name || ''), 'vi', { sensitivity: 'base' });
        });

        const usedNames = new Set();
        function reserveTopName(rawName, isFolder) {
            const clean = normalizeZipPath(rawName, false);
            if (!usedNames.has(clean.toLowerCase())) {
                usedNames.add(clean.toLowerCase());
                return clean;
            }
            const dot = isFolder ? -1 : clean.lastIndexOf('.');
            const base = dot > 0 ? clean.slice(0, dot) : clean;
            const ext = dot > 0 ? clean.slice(dot) : '';
            let n = 1;
            while (n < 5000) {
                const candidate = base + ' (' + n + ')' + ext;
                if (!usedNames.has(candidate.toLowerCase())) {
                    usedNames.add(candidate.toLowerCase());
                    return candidate;
                }
                n++;
            }
            return clean + '-' + usedNames.size;
        }

        const entries = [];
        for (const item of topItems) {
            if (item.type === 'file') {
                const unique = reserveTopName(item.name, false);
                entries.push({
                    type: 'file',
                    path: normalizeZipPath(unique, false),
                    node: item
                });
            } else {
                const uniqueFolder = reserveTopName(item.name, true);
                const subEntries = collectFolderEntries(list, item.id);
                if (subEntries.length === 0) {
                    entries.push({
                        type: 'dir',
                        path: normalizeZipPath(uniqueFolder, true),
                        updatedAt: Number.isFinite(Number(item.updatedAt)) ? Number(item.updatedAt) : Date.now()
                    });
                } else {
                    const prefix = normalizeZipPath(uniqueFolder, true);
                    for (const sub of subEntries) {
                        entries.push({
                            ...sub,
                            path: prefix + sub.path
                        });
                    }
                }
            }
        }

        return entries;
    }

    function buildLocalFileHeader(nameBytes, flags, versionNeeded, dosTime, dosDate) {
        const buf = new Uint8Array(30 + nameBytes.length);
        const dv = new DataView(buf.buffer);
        dv.setUint32(0, 0x04034b50, true);
        dv.setUint16(4, versionNeeded, true);
        dv.setUint16(6, flags, true);
        dv.setUint16(8, 0, true); // compression method: STORE
        dv.setUint16(10, dosTime, true);
        dv.setUint16(12, dosDate, true);
        dv.setUint32(14, 0, true); // crc-32 (filled via Data Descriptor for files, 0 for dirs)
        dv.setUint32(18, 0, true); // compressed size
        dv.setUint32(22, 0, true); // uncompressed size
        dv.setUint16(26, nameBytes.length, true);
        dv.setUint16(28, 0, true); // extra length
        buf.set(nameBytes, 30);
        return buf;
    }

    function buildDataDescriptor(crc, sizeBig, useZip64) {
        const len = useZip64 ? 24 : 16;
        const buf = new Uint8Array(len);
        const dv = new DataView(buf.buffer);
        dv.setUint32(0, 0x08074b50, true);
        dv.setUint32(4, crc >>> 0, true);
        if (useZip64) {
            dv.setBigUint64(8, sizeBig, true);
            dv.setBigUint64(16, sizeBig, true);
        } else {
            dv.setUint32(8, Number(sizeBig), true);
            dv.setUint32(12, Number(sizeBig), true);
        }
        return buf;
    }

    function buildCentralDirectoryHeader(entry) {
        const needSize64 = entry.size >= UINT32_MAX_BIG;
        const needOffset64 = entry.localOffset >= UINT32_MAX_BIG;
        const needZip64Extra = needSize64 || needOffset64;

        let extraBytes = new Uint8Array(0);
        if (needZip64Extra) {
            const payloadLen = (needSize64 ? 16 : 0) + (needOffset64 ? 8 : 0);
            extraBytes = new Uint8Array(4 + payloadLen);
            const edv = new DataView(extraBytes.buffer);
            edv.setUint16(0, 0x0001, true);
            edv.setUint16(2, payloadLen, true);
            let pos = 4;
            if (needSize64) {
                edv.setBigUint64(pos, entry.size, true);
                edv.setBigUint64(pos + 8, entry.size, true);
                pos += 16;
            }
            if (needOffset64) {
                edv.setBigUint64(pos, entry.localOffset, true);
            }
        }

        const buf = new Uint8Array(46 + entry.nameBytes.length + extraBytes.length);
        const dv = new DataView(buf.buffer);
        dv.setUint32(0, 0x02014b50, true);
        dv.setUint16(4, needZip64Extra ? 45 : 20, true); // version made by
        dv.setUint16(6, needZip64Extra ? 45 : 20, true); // version needed
        dv.setUint16(8, entry.flags, true);
        dv.setUint16(10, 0, true); // method: STORE
        dv.setUint16(12, entry.dosTime, true);
        dv.setUint16(14, entry.dosDate, true);
        dv.setUint32(16, entry.crc32 >>> 0, true);
        dv.setUint32(20, needSize64 ? 0xffffffff : Number(entry.size), true);
        dv.setUint32(24, needSize64 ? 0xffffffff : Number(entry.size), true);
        dv.setUint16(28, entry.nameBytes.length, true);
        dv.setUint16(30, extraBytes.length, true);
        dv.setUint16(32, 0, true); // comment length
        dv.setUint16(34, 0, true); // disk start
        dv.setUint16(36, 0, true); // internal attrs
        dv.setUint32(38, entry.isDir ? 0x10 : 0, true); // external attrs (MS-DOS directory bit)
        dv.setUint32(42, needOffset64 ? 0xffffffff : Number(entry.localOffset), true);

        buf.set(entry.nameBytes, 46);
        if (extraBytes.length > 0) {
            buf.set(extraBytes, 46 + entry.nameBytes.length);
        }
        return buf;
    }

    function buildZip64EocdAndLocator(entryCountBig, cdSizeBig, cdStartBig, zip64EocdOffset) {
        const buf = new Uint8Array(56 + 20);
        const dv = new DataView(buf.buffer);

        // ZIP64 End of Central Directory Record (56 bytes)
        dv.setUint32(0, 0x06064b50, true);
        dv.setBigUint64(4, 44n, true);
        dv.setUint16(12, 45, true);
        dv.setUint16(14, 45, true);
        dv.setUint32(16, 0, true);
        dv.setUint32(20, 0, true);
        dv.setBigUint64(24, entryCountBig, true);
        dv.setBigUint64(32, entryCountBig, true);
        dv.setBigUint64(40, cdSizeBig, true);
        dv.setBigUint64(48, cdStartBig, true);

        // ZIP64 End of Central Directory Locator (20 bytes)
        dv.setUint32(56, 0x07064b50, true);
        dv.setUint32(60, 0, true);
        dv.setBigUint64(64, zip64EocdOffset, true);
        dv.setUint32(72, 1, true);

        return buf;
    }

    function buildEocd(entryCount, cdSizeBig, cdStartBig) {
        const buf = new Uint8Array(22);
        const dv = new DataView(buf.buffer);
        const countField = entryCount >= UINT16_MAX ? UINT16_MAX : entryCount;
        const sizeField = cdSizeBig >= UINT32_MAX_BIG ? 0xffffffff : Number(cdSizeBig);
        const startField = cdStartBig >= UINT32_MAX_BIG ? 0xffffffff : Number(cdStartBig);

        dv.setUint32(0, 0x06054b50, true);
        dv.setUint16(4, 0, true);
        dv.setUint16(6, 0, true);
        dv.setUint16(8, countField, true);
        dv.setUint16(10, countField, true);
        dv.setUint32(12, sizeField, true);
        dv.setUint32(16, startField, true);
        dv.setUint16(20, 0, true);
        return buf;
    }

    function createStreamingZipWriter(writable) {
        if (!writable || typeof writable.write !== 'function') {
            throw new TypeError('createStreamingZipWriter() cần một writable có phương thức write(chunk).');
        }

        let offset = 0n;
        const entries = [];
        let activeFile = null;
        let finished = false;

        async function emit(bytes) {
            if (bytes.byteLength === 0) return;
            await writable.write(bytes);
            offset += BigInt(bytes.byteLength);
        }

        async function addDirectory(dirPath, mtimeMs) {
            if (finished) throw new Error('ZIP writer đã đóng.');
            if (activeFile) throw new Error('Phải kết thúc tệp hiện tại trước khi thêm thư mục.');

            const cleanPath = normalizeZipPath(dirPath, true);
            const nameBytes = UTF8.encode(cleanPath);
            const { dosTime, dosDate } = toDosDateTime(mtimeMs);
            const localOffset = offset;
            const flags = 0x0800; // UTF-8
            const versionNeeded = localOffset >= UINT32_MAX_BIG ? 45 : 20;

            await emit(buildLocalFileHeader(nameBytes, flags, versionNeeded, dosTime, dosDate));
            entries.push({
                isDir: true,
                nameBytes,
                localOffset,
                flags,
                dosTime,
                dosDate,
                crc32: 0,
                size: 0n
            });
        }

        async function beginFile(filePath, mtimeMs) {
            if (finished) throw new Error('ZIP writer đã đóng.');
            if (activeFile) throw new Error('Phải kết thúc tệp hiện tại trước khi mở tệp mới.');

            const cleanPath = normalizeZipPath(filePath, false);
            const nameBytes = UTF8.encode(cleanPath);
            const { dosTime, dosDate } = toDosDateTime(mtimeMs);
            const localOffset = offset;
            const flags = 0x0808; // UTF-8 + Data Descriptor
            const versionNeeded = localOffset >= UINT32_MAX_BIG ? 45 : 20;

            await emit(buildLocalFileHeader(nameBytes, flags, versionNeeded, dosTime, dosDate));
            activeFile = {
                nameBytes,
                localOffset,
                flags,
                dosTime,
                dosDate,
                crc: crc32Init(),
                size: 0n
            };
        }

        async function writeFileChunk(chunk) {
            if (!activeFile) throw new Error('Chưa gọi beginFile() trước khi ghi khối dữ liệu.');
            const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
            if (bytes.byteLength === 0) return;
            activeFile.crc = crc32Update(activeFile.crc, bytes);
            activeFile.size += BigInt(bytes.byteLength);
            await emit(bytes);
        }

        async function endFile() {
            if (!activeFile) throw new Error('Không có tệp nào đang mở để kết thúc.');
            const crc = crc32Final(activeFile.crc);
            const useZip64 = activeFile.size >= UINT32_MAX_BIG || activeFile.localOffset >= UINT32_MAX_BIG;
            await emit(buildDataDescriptor(crc, activeFile.size, useZip64));

            entries.push({
                isDir: false,
                nameBytes: activeFile.nameBytes,
                localOffset: activeFile.localOffset,
                flags: activeFile.flags,
                dosTime: activeFile.dosTime,
                dosDate: activeFile.dosDate,
                crc32: crc,
                size: activeFile.size
            });
            activeFile = null;
        }

        async function finish() {
            if (finished) throw new Error('ZIP writer đã đóng.');
            if (activeFile) throw new Error('Không thể kết thúc ZIP khi vẫn còn tệp chưa gọi endFile().');

            const cdStart = offset;
            for (const entry of entries) {
                await emit(buildCentralDirectoryHeader(entry));
            }
            const cdSize = offset - cdStart;

            if (entries.length >= UINT16_MAX || cdSize >= UINT32_MAX_BIG || cdStart >= UINT32_MAX_BIG) {
                const zip64EocdOffset = offset;
                await emit(buildZip64EocdAndLocator(BigInt(entries.length), cdSize, cdStart, zip64EocdOffset));
            }

            await emit(buildEocd(entries.length, cdSize, cdStart));
            finished = true;

            return {
                entryCount: entries.length,
                totalBytes: Number(offset)
            };
        }

        return {
            addDirectory,
            beginFile,
            writeFileChunk,
            endFile,
            finish
        };
    }

    return {
        crc32Init,
        crc32Update,
        crc32Final,
        crc32,
        toDosDateTime,
        normalizeZipPath,
        collectFolderEntries,
        collectSelectedEntries,
        createStreamingZipWriter
    };
});
