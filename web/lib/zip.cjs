'use strict';

/**
 * Minimal, read-only ZIP reader for Office documents (.docx, .pptx, .vsdx): lists entries and inflates the ones asked
 * for. Untrusted input, so: stored and deflate entries only, no paths are written anywhere, and every entry and the
 * total inflated size are capped (zip-bomb guard). The caps count the sizes the central directory declares, so an
 * entry that does not inflate to exactly its declared size is refused. Entries that share their compressed data are
 * refused too: each of them would have the same bytes inflated again, whatever size it declares.
 */

const zlib = require('node:zlib');

const EOCD = 0x06054b50,
  CENTRAL = 0x02014b50,
  LOCAL = 0x04034b50;
const MAX_ENTRY = 32 * 1024 * 1024;
const MAX_ENTRIES = 5000;

class ZipError extends Error {}

function endOfCentralDirectory(buffer) {
  for (
    let offset = buffer.length - 22;
    offset >= Math.max(0, buffer.length - 22 - 0xffff);
    offset -= 1
  ) {
    if (buffer.readUInt32LE(offset) === EOCD) return offset;
  }
  throw new ZipError('not a ZIP archive');
}

/** [{ name, method, compressedSize, size, localOffset }] from the central directory. */
function entries(buffer) {
  const end = endOfCentralDirectory(buffer);
  const count = buffer.readUInt16LE(end + 10);
  if (count > MAX_ENTRIES) throw new ZipError('too many entries');
  let offset = buffer.readUInt32LE(end + 16);
  const found = [];
  for (let index = 0; index < count; index += 1) {
    if (offset + 46 > buffer.length || buffer.readUInt32LE(offset) !== CENTRAL)
      throw new ZipError('corrupt central directory');
    const nameLength = buffer.readUInt16LE(offset + 28),
      extra = buffer.readUInt16LE(offset + 30),
      comment = buffer.readUInt16LE(offset + 32);
    found.push({
      name: buffer.toString('utf8', offset + 46, offset + 46 + nameLength),
      method: buffer.readUInt16LE(offset + 10),
      compressedSize: buffer.readUInt32LE(offset + 20),
      size: buffer.readUInt32LE(offset + 24),
      localOffset: buffer.readUInt32LE(offset + 42),
    });
    offset += 46 + nameLength + extra + comment;
  }
  return found;
}

/** The inflated bytes of one entry: never more than its declared size, which is what a caller's budget counts. */
function read(buffer, entry) {
  const mismatch = () => new ZipError(`${entry.name} does not have the size the archive declares`);
  if (entry.size > MAX_ENTRY) throw new ZipError(`${entry.name} is too large`);
  const at = entry.localOffset;
  if (at + 30 > buffer.length || buffer.readUInt32LE(at) !== LOCAL)
    throw new ZipError('corrupt local header');
  const start = at + 30 + buffer.readUInt16LE(at + 26) + buffer.readUInt16LE(at + 28);
  const data = buffer.subarray(start, start + entry.compressedSize);
  let bytes;
  if (entry.method === 0) bytes = data;
  else if (entry.method === 8) {
    try {
      // zlib accepts no limit below 1, so the length check below refuses one byte in an "empty" entry.
      bytes = zlib.inflateRawSync(data, { maxOutputLength: Math.max(1, entry.size) });
    } catch (error) {
      throw error.code === 'ERR_BUFFER_TOO_LARGE' ? mismatch() : error;
    }
  } else throw new ZipError(`${entry.name} uses an unsupported compression method`);
  if (bytes.length !== entry.size) throw mismatch();
  return bytes;
}

/** Text of every entry whose name matches `pattern`, in archive order; nothing is inflated past the total budget. */
function readMatching(buffer, pattern, { maxTotal = 64 * 1024 * 1024 } = {}) {
  const wanted = entries(buffer).filter(entry => pattern.test(entry.name));
  if (wanted.reduce((total, entry) => total + entry.size, 0) > maxTotal)
    throw new ZipError('the archive inflates beyond the size limit');
  if (wanted.reduce((total, entry) => total + entry.compressedSize, 0) > buffer.length)
    throw new ZipError('the entries of the archive overlap');
  return wanted.map(entry => ({
    name: entry.name,
    text: read(buffer, entry).toString('utf8'),
  }));
}

module.exports = { entries, read, readMatching, ZipError };
