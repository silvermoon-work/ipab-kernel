import { createHash } from "node:crypto";
import { access, mkdir, mkdtemp, open, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { KernelProtocolError } from "./errors.js";
import { cidBytes } from "./v2.js";

const CID_BYTES = 36;
const MAX_BLOCK = 2 * 1024 * 1024;
const MAX_PENDING_BYTES = 128 * 1024 * 1024;
const MAX_VISITED = 1_048_576;
const HEADER_PREFIX = Buffer.from("a265726f6f747381d82a582500", "hex");
const HEADER_SUFFIX = Buffer.from("6776657273696f6e01", "hex");

function invalid(reason: string): never {
  throw new KernelProtocolError(`Invalid CAR download: ${reason}`, 200);
}

class PbReader {
  private at = 0;
  constructor(private readonly data: Buffer) {}
  get end(): boolean { return this.at === this.data.length; }

  uint(): bigint {
    let value = 0n;
    for (let shift = 0; shift < 64; shift += 7) {
      const byte = this.data[this.at++];
      if (byte === undefined || (shift === 63 && byte > 1)) invalid("truncated or overflowing DAG-PB varint");
      value |= BigInt(byte & 127) << BigInt(shift);
      if (byte < 128) {
        if (shift && byte === 0) invalid("non-shortest DAG-PB varint");
        return value;
      }
    }
    return invalid("overflowing DAG-PB varint");
  }

  bytes(): Buffer {
    const length = this.uint();
    if (length > BigInt(this.data.length - this.at)) invalid("truncated DAG-PB field");
    const start = this.at;
    this.at += Number(length);
    return this.data.subarray(start, this.at);
  }
}

function isBinaryCid(value: Buffer): boolean {
  return value.length === CID_BYTES && value[0] === 1 && (value[1] === 0x55 || value[1] === 0x70) &&
    value[2] === 0x12 && value[3] === 32;
}

function linkCids(block: Buffer): Buffer {
  const reader = new PbReader(block);
  const reversed = Buffer.allocUnsafe(block.length);
  let start = reversed.length;
  while (!reader.end) {
    const tag = reader.uint();
    if (tag === 10n) {
      reader.bytes();
      if (!reader.end) invalid("DAG-PB links must precede the single Data field");
      break;
    }
    if (tag !== 18n) invalid("unknown DAG-PB field");
    const link = new PbReader(reader.bytes());
    if (link.uint() !== 10n) invalid("missing DAG-PB Link Hash");
    const linkCid = link.bytes();
    if (!isBinaryCid(linkCid)) invalid("invalid DAG-PB link CID");
    let field = link.uint();
    if (field === 18n) {
      const name = link.bytes();
      if (!Buffer.from(name.toString("utf8"), "utf8").equals(name)) invalid("invalid DAG-PB link name");
      field = link.uint();
    }
    if (field !== 24n) invalid("missing DAG-PB Link Tsize");
    link.uint();
    if (!link.end) invalid("unexpected DAG-PB Link field");
    start -= CID_BYTES;
    linkCid.copy(reversed, start);
  }
  return reversed.subarray(start);
}

async function* records(source: AsyncIterable<Buffer>): AsyncGenerator<{ prefix: Buffer; data: Buffer }> {
  let prefix = Buffer.allocUnsafe(4);
  let prefixLength = 0;
  let length = 0;
  let data: Buffer | undefined;
  let offset = 0;
  let header = true;
  for await (const chunk of source) {
    let at = 0;
    while (at < chunk.length) {
      if (!data) {
        const byte = chunk[at++]!;
        if (prefixLength === prefix.length) invalid("record varint is too large");
        length += (byte & 127) * 2 ** (7 * prefixLength);
        prefix[prefixLength++] = byte;
        if (byte >= 128) continue;
        if ((prefixLength > 1 && byte === 0) ||
            length < (header ? 1 : CID_BYTES) || length > (header ? 4096 : MAX_BLOCK + CID_BYTES)) {
          invalid("record length is invalid");
        }
        data = Buffer.allocUnsafe(length);
      }
      const copied = chunk.copy(data, offset, at, at + data.length - offset);
      at += copied;
      offset += copied;
      if (offset === data.length) {
        yield { prefix: prefix.subarray(0, prefixLength), data };
        data = undefined;
        offset = length = prefixLength = 0;
        prefix = Buffer.allocUnsafe(4);
        header = false;
      }
    }
  }
  if (header || prefixLength) invalid("missing header or truncated record");
}

async function absent(file: string): Promise<boolean> {
  try {
    await access(file);
    return false;
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return true;
    throw error;
  }
}

/**
 * Validate the canonical root-first DFS and each block's digest without holding the
 * archive or its visited set in memory. Temporary files contain only CIDs.
 */
export async function* verifyCar(source: AsyncIterable<Buffer>, root: string): AsyncGenerator<Buffer> {
  const rootCid = cidBytes(root);
  if (!rootCid) invalid("invalid root CID");
  const expectedHeader = Buffer.concat([HEADER_PREFIX, rootCid, HEADER_SUFFIX]);
  const dir = await mkdtemp(join(tmpdir(), "ipab-car-"));
  try {
    const stack = await open(join(dir, "pending"), "w+");
    try {
      let next: Buffer | undefined = rootCid;
      let pending = 0;
      let visited = 0;
      let needHeader = true;
      const buckets = new Uint8Array(256);
      const marker = (id: Buffer) => join(dir, id.subarray(4, 5).toString("hex"), id.toString("hex"));
      for await (const { prefix, data } of records(source)) {
        if (needHeader) {
          if (!data.equals(expectedHeader)) invalid("header does not declare the requested single CARv1 root");
          needHeader = false;
        } else {
          const id = data.subarray(0, CID_BYTES);
          const block = data.subarray(CID_BYTES);
          if (!next?.equals(id)) invalid("unexpected, repeated or out-of-order block");
          if (!createHash("sha256").update(block).digest().equals(id.subarray(4))) invalid("block digest mismatch");
          const links = id[1] === 0x70 ? linkCids(block) : undefined;
          if (++visited > MAX_VISITED || pending + (links?.length ?? 0) > MAX_PENDING_BYTES) {
            invalid("temporary closure index exceeds its limit");
          }
          const bucket = id[4]!;
          if (!buckets[bucket]) {
            await mkdir(join(dir, id.subarray(4, 5).toString("hex")));
            buckets[bucket] = 1;
          }
          await writeFile(marker(id), "", { flag: "wx" });
          if (links?.length) {
            for (let written = 0; written < links.length;) {
              const { bytesWritten } = await stack.write(links, written, links.length - written, pending + written);
              if (!bytesWritten) invalid("could not write closure index");
              written += bytesWritten;
            }
            pending += links.length;
          }
          next = undefined;
          const child = Buffer.allocUnsafe(CID_BYTES);
          while (pending > 0) {
            pending -= CID_BYTES;
            for (let read = 0; read < CID_BYTES;) {
              const { bytesRead } = await stack.read(child, read, CID_BYTES - read, pending + read);
              if (!bytesRead) invalid("could not read closure index");
              read += bytesRead;
            }
            if (await absent(marker(child))) {
              next = child;
              break;
            }
          }
        }
        yield prefix;
        yield data;
      }
      if (next !== undefined) invalid("missing block in root closure");
    } finally {
      await stack.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
