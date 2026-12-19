import { manifestRank, type Manifest } from "./archive";

type Directory = FileSystemDirectoryHandle & {
  values(): AsyncIterableIterator<FileSystemHandle>;
};
export type Picker = () => Promise<Directory>;
export const picker = () =>
  (window as Window & { showDirectoryPicker?: Picker }).showDirectoryPicker?.bind(window);
const ignored =
  /^(node_modules|\.venv|venv|\.git|site-packages|__pycache__|\.next|__MACOSX|\.npm-cache|\.npm-online|\.uv-cache|\.tox|\.mypy_cache|\.pytest_cache|\.gradle|\.idea|\.cache)$/i;
const accepted = (name: string) =>
  manifestRank(name) >= 0 || /^(base|head)\.json$/i.test(name);
const pause = () => new Promise<void>((done) => setTimeout(done, 0));
type Progress = (n: number) => void;
function check(signal: AbortSignal, files: Manifest[]) {
  signal.throwIfAborted();
  if (files.length > 500)
    throw Error(
      "More than 500 matching files. Select a smaller project folder or choose a manifest directly.",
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
  return { name: root.name, count, files };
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
  return { name, count: list.length, files };
}
