import zlib from 'node:zlib';

export interface ZipExtractionLimits {
  maxArchiveBytes?: number;
  maxTotalUncompressedBytes?: number;
  maxFileBytes?: number;
  maxFiles?: number;
  maxCompressionRatio?: number;
  stripCommonRoot?: boolean;
}

export interface ExtractedZipEntry {
  path: string;
  content: Buffer;
  size: number;
}

export class ZipSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ZipSecurityError';
  }
}

export class ZipFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ZipFormatError';
  }
}

const DEFAULT_LIMITS: Required<ZipExtractionLimits> = {
  maxArchiveBytes: 10 * 1024 * 1024, // 10 MB
  maxTotalUncompressedBytes: 25 * 1024 * 1024, // 25 MB
  maxFileBytes: 5 * 1024 * 1024, // 5 MB
  maxFiles: 500,
  maxCompressionRatio: 100,
  stripCommonRoot: true,
};

const EOCD_SIGNATURE = 0x06054b50;
const CD_SIGNATURE = 0x02014b50;
const LFH_SIGNATURE = 0x04034b50;

export function normalizeSafeArchivePath(rawPath: string): string {
  if (!rawPath || rawPath.includes('\0')) {
    throw new ZipSecurityError(`Invalid archive entry path containing null byte or empty name`);
  }

  const slashNormalized = rawPath.replace(/\\/g, '/');

  if (
    slashNormalized.startsWith('/') ||
    /^[a-zA-Z]:/.test(slashNormalized) ||
    slashNormalized.startsWith('//')
  ) {
    throw new ZipSecurityError(`ZIP path traversal blocked: absolute path '${rawPath}'`);
  }

  const segments = slashNormalized.split('/').filter((seg) => seg.length > 0 && seg !== '.');
  for (const seg of segments) {
    if (seg === '..') {
      throw new ZipSecurityError(`ZIP path traversal blocked: parent segment '..' in '${rawPath}'`);
    }
  }

  return segments.join('/');
}

function findEndOfCentralDirectory(buf: Buffer): number {
  const minOffset = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOffset; i -= 1) {
    if (buf.readUInt32LE(i) === EOCD_SIGNATURE) {
      return i;
    }
  }
  return -1;
}

/**
 * Safely extracts files from a ZIP archive Buffer using Node's built-in `zlib`,
 * enforcing Zip Slip path traversal checks, symlink rejection, entry limits, and ZIP bomb limits.
 */
export function extractZipBufferSafely(
  archive: Buffer,
  options: ZipExtractionLimits = {},
): Record<string, Buffer> {
  const limits = { ...DEFAULT_LIMITS, ...options };

  if (!Buffer.isBuffer(archive) || archive.length < 22) {
    throw new ZipFormatError('Invalid ZIP archive: buffer is too small');
  }
  if (archive.length > limits.maxArchiveBytes) {
    throw new ZipSecurityError(
      `ZIP archive size (${archive.length} bytes) exceeds maximum allowed (${limits.maxArchiveBytes} bytes)`,
    );
  }

  const eocdOffset = findEndOfCentralDirectory(archive);
  if (eocdOffset < 0) {
    throw new ZipFormatError('Invalid ZIP archive: End of Central Directory record not found');
  }

  const entryCount = archive.readUInt16LE(eocdOffset + 10);
  const cdSize = archive.readUInt32LE(eocdOffset + 12);
  const cdOffset = archive.readUInt32LE(eocdOffset + 16);

  if (entryCount > limits.maxFiles) {
    throw new ZipSecurityError(
      `ZIP archive contains ${entryCount} entries, exceeding limit of ${limits.maxFiles}`,
    );
  }
  if (cdOffset + cdSize > archive.length) {
    throw new ZipFormatError('Invalid ZIP archive: Central Directory out of bounds');
  }

  const extracted: ExtractedZipEntry[] = [];
  let cursor = cdOffset;
  let totalUncompressed = 0;

  for (let i = 0; i < entryCount; i += 1) {
    if (cursor + 46 > archive.length || archive.readUInt32LE(cursor) !== CD_SIGNATURE) {
      throw new ZipFormatError(`Invalid ZIP Central Directory header at entry ${i}`);
    }

    const compressionMethod = archive.readUInt16LE(cursor + 10);
    const compressedSize = archive.readUInt32LE(cursor + 20);
    const uncompressedSize = archive.readUInt32LE(cursor + 24);
    const nameLen = archive.readUInt16LE(cursor + 28);
    const extraLen = archive.readUInt16LE(cursor + 30);
    const commentLen = archive.readUInt16LE(cursor + 32);
    const externalAttrs = archive.readUInt32LE(cursor + 38);
    const localHeaderOffset = archive.readUInt32LE(cursor + 42);

    const nameStart = cursor + 46;
    const rawName = archive.subarray(nameStart, nameStart + nameLen).toString('utf8');
    cursor = nameStart + nameLen + extraLen + commentLen;

    // Reject POSIX symlinks (mode 0120000 in upper 16 bits of external attributes)
    const unixMode = (externalAttrs >>> 16) & 0o170000;
    if (unixMode === 0o120000) {
      throw new ZipSecurityError(`ZIP symlink entry '${rawName}' is forbidden`);
    }

    // Validate path even for directories so traversal directory entries are blocked
    const isDir = rawName.endsWith('/') || rawName.endsWith('\\');
    const safePath = normalizeSafeArchivePath(rawName);
    if (isDir || !safePath) {
      continue;
    }

    if (uncompressedSize > limits.maxFileBytes) {
      throw new ZipSecurityError(
        `ZIP entry '${safePath}' size (${uncompressedSize} bytes) exceeds max file limit (${limits.maxFileBytes} bytes)`,
      );
    }

    if (compressedSize > 0 && uncompressedSize / compressedSize > limits.maxCompressionRatio) {
      throw new ZipSecurityError(
        `ZIP bomb detected for '${safePath}': compression ratio exceeds ${limits.maxCompressionRatio}x`,
      );
    }

    if (localHeaderOffset + 30 > archive.length || archive.readUInt32LE(localHeaderOffset) !== LFH_SIGNATURE) {
      throw new ZipFormatError(`Invalid ZIP Local File Header for '${safePath}'`);
    }

    const lfhNameLen = archive.readUInt16LE(localHeaderOffset + 26);
    const lfhExtraLen = archive.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
    const dataEnd = dataStart + compressedSize;

    if (dataEnd > archive.length) {
      throw new ZipFormatError(`Corrupted ZIP entry '${safePath}': compressed payload out of bounds`);
    }

    const compressedData = archive.subarray(dataStart, dataEnd);
    let content: Buffer;
    if (compressionMethod === 0) {
      content = Buffer.from(compressedData);
    } else if (compressionMethod === 8) {
      content = zlib.inflateRawSync(compressedData, {
        maxOutputLength: limits.maxFileBytes + 1,
      });
    } else {
      throw new ZipFormatError(
        `Unsupported ZIP compression method (${compressionMethod}) for '${safePath}'`,
      );
    }

    if (content.length > limits.maxFileBytes) {
      throw new ZipSecurityError(
        `Decompressed entry '${safePath}' (${content.length} bytes) exceeds max file limit (${limits.maxFileBytes} bytes)`,
      );
    }

    totalUncompressed += content.length;
    if (totalUncompressed > limits.maxTotalUncompressedBytes) {
      throw new ZipSecurityError(
        `Total decompressed ZIP size (${totalUncompressed} bytes) exceeds limit (${limits.maxTotalUncompressedBytes} bytes)`,
      );
    }

    extracted.push({ path: safePath, content, size: content.length });
  }

  // Optionally strip a single top-level wrapper folder (e.g. "my-project/foundry.toml")
  let prefixToStrip = '';
  if (limits.stripCommonRoot && extracted.length > 0) {
    const firstSegments = new Set(
      extracted.map((e) => {
        const idx = e.path.indexOf('/');
        return idx > 0 ? e.path.slice(0, idx) : '';
      }),
    );
    if (firstSegments.size === 1) {
      const [onlyRoot] = Array.from(firstSegments);
      // Do not strip standard project source directories themselves
      const reservedRoots = new Set(['src', 'contracts', 'lib', 'node_modules', 'interfaces', 'libraries']);
      if (onlyRoot && !reservedRoots.has(onlyRoot)) {
        prefixToStrip = `${onlyRoot}/`;
      }
    }
  }

  const result: Record<string, Buffer> = {};
  for (const entry of extracted) {
    const finalPath = prefixToStrip ? entry.path.slice(prefixToStrip.length) : entry.path;
    if (finalPath) {
      result[finalPath] = entry.content;
    }
  }
  return result;
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Creates a standard ZIP buffer (Deflate or Store) from a map of relative paths to Buffer/string contents.
 * Useful for testing safe & malicious archives and reproducible project bundles.
 */
export function createZipBuffer(
  files: Record<string, string | Buffer>,
  options: { compress?: boolean; unixModeOverrides?: Record<string, number> } = {},
): Buffer {
  const compress = options.compress ?? true;
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const [entryName, rawContent] of Object.entries(files)) {
    const nameBuf = Buffer.from(entryName, 'utf8');
    const dataBuf = Buffer.isBuffer(rawContent) ? rawContent : Buffer.from(rawContent, 'utf8');
    const checksum = crc32(dataBuf);
    const compressedBuf = compress ? zlib.deflateRawSync(dataBuf) : dataBuf;
    const method = compress ? 8 : 0;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(LFH_SIGNATURE, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(checksum, 14);
    lfh.writeUInt32LE(compressedBuf.length, 18);
    lfh.writeUInt32LE(dataBuf.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);

    localParts.push(lfh, nameBuf, compressedBuf);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(CD_SIGNATURE, 0);
    cdh.writeUInt16LE(0x0314, 4); // Unix version made by
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(checksum, 16);
    cdh.writeUInt32LE(compressedBuf.length, 20);
    cdh.writeUInt32LE(dataBuf.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    const unixMode = options.unixModeOverrides?.[entryName] ?? 0o100644;
    cdh.writeUInt32LE((unixMode << 16) >>> 0, 38);
    cdh.writeUInt32LE(offset, 42);

    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + compressedBuf.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(EOCD_SIGNATURE, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(Object.keys(files).length, 8);
  eocd.writeUInt16LE(Object.keys(files).length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}
