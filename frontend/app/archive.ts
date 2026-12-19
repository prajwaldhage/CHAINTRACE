export type Manifest = Pick<
  File,
  "name" | "webkitRelativePath" | "lastModified" | "size" | "text"
>;
export function manifestRank(name: string) {
  const n = name.toLowerCase();
  const rank = [
    "uv.lock",
    "poetry.lock",
    "bom.json",
    "sbom.json",
    "requirements.txt",
    "pyproject.toml",
  ].indexOf(n);
  return rank !== -1
    ? rank
    : /^requirements[-_.].+\.(txt|in)$|^requirements\.in$|\.cdx\.json$/.test(n)
      ? 6
      : -1;
}
export const maxManifest = 20_000_000;
export async function readZip(file: File): Promise<Manifest[]> {
  if (file.size > 250_000_000)
    throw Error("Choose a ZIP up to 250 MB or use Project folder.");
  const { ZipReader, BlobReader } = await import("@zip.js/zip.js");
  const reader = new ZipReader(new BlobReader(file), { useWebWorkers: false });
  const result: Manifest[] = [];
  let count = 0;
  try {
    for await (const entry of reader.getEntriesGenerator()) {
      if (++count > 30000)
        throw Error("Too many ZIP entries. Use Project folder instead.");
      const path = entry.filename.replaceAll("\\", "/");
      if (
        entry.directory ||
        path.startsWith("/") ||
        path.split("/").includes("..") ||
        /^[a-z]:/i.test(path)
      )
        continue;
      const name = path.split("/").pop()!;
      if (manifestRank(name) < 0 && !/^(base|head)\.json$/i.test(name))
        continue;
      result.push({
        name,
        webkitRelativePath: file.name.replace(/\.zip$/i, "") + "/" + path,
        lastModified: file.lastModified,
        size: entry.uncompressedSize,
        async text() {
          if (entry.encrypted)
            throw Error("Encrypted manifest. Select an unencrypted ZIP.");
          let size = 0;
          const chunks: Uint8Array[] = [];
          await entry.getData(
            new WritableStream<Uint8Array>({
              write(chunk) {
                size += chunk.length;
                if (size > maxManifest || size > entry.uncompressedSize)
                  throw Error("Manifest exceeds its size limit.");
                chunks.push(chunk.slice());
              },
            }),
            { checkSignature: true, useWebWorkers: false },
          );
          if (size !== entry.uncompressedSize)
            throw Error("Incomplete manifest. Check the ZIP.");
          const bytes = new Uint8Array(size);
          let offset = 0;
          for (const chunk of chunks) {
            bytes.set(chunk, offset);
            offset += chunk.length;
          }
          return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        },
      });
    }
  } catch (e) {
    if (count > 30000) throw e;
    throw Error("Cannot read this ZIP. Choose a valid, unencrypted ZIP file.");
  } finally {
    await reader.close();
  }
  return result;
}
