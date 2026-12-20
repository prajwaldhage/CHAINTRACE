import { attachSources, sourceCandidate, manifestRank, type Manifest } from "./archive";

type Directory = FileSystemDirectoryHandle & {
  values(): AsyncIterableIterator<FileSystemHandle>;
};
export type Picker = () => Promise<Directory>;
export const picker = () =>
  (window as Window & { showDirectoryPicker?: Picker }).showDirectoryPicker?.bind(window);
const ignored =
  /^(node_modules|\.venv|venv|\.git|site-packages|__pycache__|\.next|__MACOSX|\.npm-cache|\.npm-online|\.uv-cache|\.tox|\.mypy_cache|\.pytest_cache|\.gradle|\.idea|\.cache)$/i;
const accepted = (name: string) =>
  sourceCandidate(name) || manifestRank(name) >= 0 || /^(base|head)\.json$/i.test(name);
const pause = () => new Promise<void>((done) => setTimeout(done, 0));
type Progress = (n: number) => void;
function check(signal: AbortSignal, files: Manifest[]) {
  signal.throwIfAborted();
  if (files.length > 30000)
    throw Error(
      "More than 30000 matching files. Select a smaller project folder or choose a manifest directly.",
    );
}
export async function scanDirectory(
  root: Directory,
  progress: Progress,
  signal: AbortSignal,
) {
  const queue = [{ dir: root, path: root.name }];
  const files: Manifest[] = [];
  let count = 0;
  for (let i = 0; i < queue.length; i++) {
    const { dir, path } = queue[i];
    for await (const entry of dir.values()) {
      check(signal, files);
      if (++count % 128 === 0) {
        progress(count);
        await pause();
      }
      if (entry.kind === "directory") {
        if (!ignored.test(entry.name))
          queue.push({
            dir: entry as Directory,
            path: path + "/" + entry.name,
          });
      } else if (accepted(entry.name)) {
        if (sourceCandidate(entry.name) && !entry.name.endsWith(".py")) {
          files.push({name: entry.name, webkitRelativePath: path + "/" + entry.name,
            size: 0, lastModified: 0, text: async () => ""});
          continue;
        }
        const f = await (entry as FileSystemFileHandle).getFile();
        files.push({
          name: f.name,
          lastModified: f.lastModified,
          size: f.size,
          webkitRelativePath: path + "/" + f.name,
          text: () => f.text(),
        });
      }
    }
  }
  check(signal, files);
  return { name: root.name, count, files: attachSources(files) };
}
export async function scanList(
  list: FileList,
  progress: Progress,
  signal: AbortSignal,
) {
  const files: Manifest[] = [];
  const name = list[0]?.webkitRelativePath.split("/")[0] || "Folder";
  for (let i = 0; i < list.length; i++) {
    if (i % 128 === 0) {
      progress(i);
      await pause();
      check(signal, files);
    }
    const f = list[i];
    if (
      accepted(f.name) &&
      !f.webkitRelativePath
        .split("/")
        .slice(1, -1)
        .some((n) => ignored.test(n))
    )
      files.push(f);
  }
  check(signal, files);
  return { name, count: list.length, files: attachSources(files) };
}

export async function scanDrop(
  transfer: DataTransfer,
  progress: Progress,
  signal: AbortSignal,
) {
  const queue = Array.from(transfer.items)
    .map((item) => item.webkitGetAsEntry?.())
    .filter((entry): entry is FileSystemEntry => !!entry);
  const files: Manifest[] = [];
  const name = queue.length === 1 ? queue[0].name : "Dropped files";
  let count = 0;
  for (const entry of queue) {
    check(signal, files);
    if (++count % 128 === 0) {
      progress(count);
      await pause();
    }
    if (entry.isDirectory && !ignored.test(entry.name)) {
      const reader = (entry as FileSystemDirectoryEntry).createReader();
      // Browsers may return only one batch per call.
      while (true) {
        signal.throwIfAborted();
        const batch = await new Promise<FileSystemEntry[]>((resolve, reject) =>
          reader.readEntries(resolve, reject),
        );
        if (!batch.length) break;
        for (const child of batch) queue.push(child);
      }
    } else if (entry.isFile && accepted(entry.name)) {
      const file = await new Promise<File>((resolve, reject) =>
        (entry as FileSystemFileEntry).file(resolve, reject),
      );
      files.push({
        name: file.name,
        size: file.size,
        lastModified: file.lastModified,
        webkitRelativePath: entry.fullPath.replace(/^\//, ""),
        text: () => file.text(),
      });
    }
  }
  check(signal, files);
  return { name, count, files: attachSources(files) };
}
