"use client";
import { picker, scanDirectory, scanList } from "./folder";
import { useRef, useState, useEffect } from "react";
import { FolderOpen, FileArchive, FileText, CheckCircle2 } from "lucide-react";
import { readZip, maxManifest, manifestRank, type Manifest } from "./archive";

type Source = {
  kind: string;
  name: string;
  count: number;
  files: Manifest[];
  reports?: Manifest[];
};
type Props = {
  busy: boolean;
  source?: Source;
  manifest?: Manifest;
  onChange: (source?: Source, selected?: Manifest) => void;
  onBusy: (state: boolean) => void;
};
const unsupported =
  "No supported Python manifest found. Select a folder with requirements.txt, pyproject.toml, uv.lock, poetry.lock or a CycloneDX JSON file. For other CycloneDX filenames, choose Manifest directly.";
const dragWarning =
  "May freeze on large folders. Prefer drag-and-drop, Project folder or ZIP.";
function sorted(files: Manifest[]) {
  return files
    .filter(
      (f) =>
        manifestRank(f.name) >= 0 &&
        !/(^|\/)(node_modules|\.venv|venv|\.git|site-packages|__pycache__|\.next|__MACOSX|\.npm-cache|\.uv-cache|\.tox|\.mypy_cache|\.pytest_cache|\.gradle|\.idea|\.cache)\//i.test(
          f.webkitRelativePath.split("/").slice(1).join("/"),
        ),
    )
    .sort(
      (a, b) =>
        a.webkitRelativePath.split("/").length -
          b.webkitRelativePath.split("/").length ||
        manifestRank(a.name) - manifestRank(b.name) ||
        a.webkitRelativePath.localeCompare(b.webkitRelativePath),
    );
}
export type { Source };
export function Importer({ busy, source, manifest, onChange, onBusy }: Props) {
  const [error, fail] = useState("");
  const active = useRef<AbortController | null>(null);
  const [native, setNative] = useState(false);
  const [progress, setProgress] = useState<number | null>(null);
  const [dragOver, setDragOver] = useState(false);
  useEffect(() => {
    setNative(Boolean(picker()));
    return () => active.current?.abort();
  }, []);
  function stop() {
    active.current?.abort();
    active.current = null;
    setProgress(null);
    onBusy(false);
  }
  function choose(s: Source, f: Manifest) {
    const oversized = f.size > maxManifest;
    fail(
      oversized ? "This manifest exceeds 20 MB. Choose a smaller file." : "",
    );
    onChange(s, oversized ? undefined : f);
  }
  async function read(input: File | FileList | "picker" | DragEvent) {
    active.current?.abort();
    const controller = new AbortController();
    active.current = controller;
    const { signal } = controller;
    fail("");
    onBusy(true);
    try {
      let name: string,
        kind: string,
        count = 1,
        raw: Manifest[];
      if (input === "picker" || input instanceof FileList) {
        const root = input === "picker" ? await picker()!() : null;
        signal.throwIfAborted();
        setProgress(0);
        const track = (n: number) => {
          if (!signal.aborted) setProgress(n);
        };
        const result = root
          ? await scanDirectory(root, track, signal)
          : await scanList(input as FileList, track, signal);
        name = result.name;
        count = result.count;
        raw = result.files;
        kind = "Folder";
      } else if (input instanceof DragEvent) {
        signal.throwIfAborted();
        setProgress(0);
        const track = (n: number) => {
          if (!signal.aborted) setProgress(n);
        };
        const dt = input.dataTransfer!;
        const items = dt.items;
        const entries: FileSystemEntry[] = [];
        for (let i = 0; i < items.length; i++) {
          const item = items[i];
          if (item.kind === "file" || item.kind === "directory") {
            const entry = item.webkitGetAsEntry();
            if (entry) {
              entries.push(entry);
            }
          }
        }
        // Sort entries: directories first, then files
        const dirEntries: FileSystemDirectoryEntry[] = [];
        const fileEntries: FileSystemFileEntry[] = [];
        for (const e of entries) {
          if (e.kind === "directory") {
            dirEntries.push(e as FileSystemDirectoryEntry);
          } else if (e.kind === "file") {
            fileEntries.push(e as FileSystemFileEntry);
          }
        }
        const allFiles: Manifest[] = [];
        const queue = [...dirEntries, ...fileEntries];
        let dirIndex = 0;
        while (dirIndex < queue.length) {
          signal.throwIfAborted();
          const entry = queue[dirIndex];
          dirIndex++;
          if (entry.kind === "directory") {
            const dirEntry = entry as FileSystemDirectoryEntry;
            // Check ignored regex BEFORE entering directory
            const reader = dirEntry.createReader();
            const dirEntriesList = await new Promise<
              { kind: string; name: string }[]
            >((resolve, reject) => {
              if (signal.aborted) return;
              reader.readEntries((results) => {
                resolve(results);
              }, reject);
            });
            for (const ofEntry of dirEntriesList) {
              if (signal.aborted) break;
              const name = ofEntry.name;
              // Skip ignored directories BEFORE entering them
              if (
                /^(node_modules|\.venv|venv|\.git|site-packages|__pycache__|\.next|__MACOSX|\.npm-cache|\.uv-cache|\.tox|\.mypy_cache|\.pytest_cache|\.gradle|\.idea|\.cache)$/i.test(
                  name,
                )
              ) {
                continue;
              }
              if (ofEntry.kind === "directory") {
                queue.push(ofEntry as FileSystemDirectoryEntry);
              } else if (ofEntry.kind === "file") {
                try {
                  const file = await ofEntry.file();
                  const reader = new FileReader();
                  reader.onloadend = () => {
                    allFiles.push({
                      name: ofEntry.name,
                      lastModified: file.lastModified,
                      size: file.size,
                      webkitRelativePath: name,
                      text: () => reader.result as string,
                    });
                  };
                  reader.readAsText(file);
                } catch (e) {
                  // Skip unreadable files
                }
              }
              if (allFiles.length % 128 === 0) {
                progressCb(allFiles.length);
                await new Promise<void>((resolve) => setTimeout(resolve, 0));
              }
              check(signal, allFiles);
            }
          } else if (ofEntry.kind === "file") {
            try {
              const file = await ofEntry.file();
              const reader = new FileReader();
              reader.onloadend = () => {
                allFiles.push({
                  name: ofEntry.name,
                  lastModified: file.lastModified,
                  size: file.size,
                  webkitRelativePath: ofEntry.name,
                  text: () => reader.result as string,
                });
              };
              reader.readAsText(file);
            } catch (e) {
              // Skip unreadable files
            }
          }
          if (allFiles.length % 128 === 0) {
            progressCb(allFiles.length);
            await new Promise<void>((resolve) => setTimeout(resolve, 0));
          }
          check(signal, allFiles);
        }
        // Also process file entries directly
        for (const fe of fileEntries) {
          try {
            const file = await fe.file();
            const reader = new FileReader();
            reader.onloadend = () => {
              allFiles.push({
                name: fe.name,
                lastModified: file.lastModified,
                size: file.size,
                webkitRelativePath: fe.name,
                text: () => reader.result as string,
              });
            };
            reader.readAsText(file);
          } catch (e) {
            // Skip unreadable files
          }
        }
        name = "Drop target";
        count = allFiles.length;
        raw = allFiles;
        kind = "Folder";
      } else {
        const zip = /\.zip$/i.test(input.name);
        if (
          !zip &&
          !/\.(txt|in|lock|json)$|^pyproject\.toml$/i.test(input.name)
        )
          throw Error(unsupported);
        name = input.name;
        kind = zip ? "ZIP" : "Manifest";
        raw = zip ? await readZip(input) : [input];
      }
      signal.throwIfAborted();
      const files = kind === "Manifest" ? raw : sorted(raw);
      if (!files.length) throw Error(unsupported);
      const reports = raw.filter((f) => /^(base|head)\.json$/i.test(f.name));
      onChange();
      choose(
        { kind, name, count, files, reports },
        files.find((f) => f.size <= maxManifest) ?? files[0],
      );
    } catch (e) {
      if (
        signal.aborted ||
        (e instanceof DOMException && e.name === "AbortError")
      )
        return;
      onChange();
      fail(
        e instanceof DOMException
          ? "Folder access unavailable. Use the alternate folder picker or select a manifest."
          : e instanceof Error
            ? e.message
            : "Cannot read this project.",
      );
    } finally {
      if (active.current === controller) stop();
    }
  }
  const types = [
    { title: "Project folder", icon: FolderOpen, accept: "" },
    { title: "Project ZIP", icon: FileArchive, accept: ".zip,application/zip" },
    {
      title: "Manifest",
      icon: FileText,
      accept: ".lock,.txt,.json,.zip,.toml,.in",
    },
  ];
  // Drag-and-drop zone event handlers
  useEffect(() => {
    const dropZone = document.getElementById("drop-zone")!;
    const handleDragOver = (e: DragEvent) => {
      e.preventDefault();
      e.stopPropagation();
      setDragOver(true);
    };
    const handleDragLeave = (e: DragEvent) => {
      e.preventDefault();
      e.stopPropagation();
      setDragOver(false);
    };
    const handleDrop = async (e: DragEvent) => {
      e.preventDefault();
      e.stopPropagation();
      setDragOver(false);
      active.current?.abort();
      active.current = null;
      setProgress(null);
      onBusy(true);
      try {
        const dt = e.dataTransfer!;
        const items = dt.items;
        const entries: FileSystemEntry[] = [];
        for (let i = 0; i < items.length; i++) {
          const item = items[i];
          if (item.kind === "file" || item.kind === "directory") {
            const entry = item.webkitGetAsEntry();
            if (entry) {
              entries.push(entry);
            }
          }
        }
        // Sort entries: directories first, then files
        const dirEntries: FileSystemDirectoryEntry[] = [];
        const fileEntries: FileSystemFileEntry[] = [];
        for (const e of entries) {
          if (e.kind === "directory") {
            dirEntries.push(e as FileSystemDirectoryEntry);
          } else if (e.kind === "file") {
            fileEntries.push(e as FileSystemFileEntry);
          }
        }
        const allFiles: Manifest[] = [];
        const queue = [...dirEntries, ...fileEntries];
        let dirIndex = 0;
        while (dirIndex < queue.length) {
          signal.throwIfAborted();
          const entry = queue[dirIndex];
          dirIndex++;
          if (entry.kind === "directory") {
            const dirEntry = entry as FileSystemDirectoryEntry;
            // Check ignored regex BEFORE entering directory
            const reader = dirEntry.createReader();
            const dirEntriesList = await new Promise<
              { kind: string; name: string }[]
            >((resolve, reject) => {
              if (signal.aborted) return;
              reader.readEntries((results) => {
                resolve(results);
              }, reject);
            });
            for (const ofEntry of dirEntriesList) {
              if (signal.aborted) break;
              const name = ofEntry.name;
              // Skip ignored directories BEFORE entering them
              if (
                /^(node_modules|\.venv|venv|\.git|site-packages|__pycache__|\.next|__MACOSX|\.npm-cache|\.uv-cache|\.tox|\.mypy_cache|\.pytest_cache|\.gradle|\.idea|\.cache)$/i.test(
                  name,
                )
              ) {
                continue;
              }
              if (ofEntry.kind === "directory") {
                queue.push(ofEntry as FileSystemDirectoryEntry);
              } else if (ofEntry.kind === "file") {
                try {
                  const file = await ofEntry.file();
                  const reader = new FileReader();
                  reader.onloadend = () => {
                    allFiles.push({
                      name: ofEntry.name,
                      lastModified: file.lastModified,
                      size: file.size,
                      webkitRelativePath: name,
                      text: () => reader.result as string,
                    });
                  };
                  reader.readAsText(file);
                } catch (e) {
                  // Skip unreadable files
                }
              }
              if (allFiles.length % 128 === 0) {
                progressCb(allFiles.length);
                await new Promise<void>((resolve) => setTimeout(resolve, 0));
              }
              check(signal, allFiles);
            }
          } else if (ofEntry.kind === "file") {
            try {
              const file = await ofEntry.file();
              const reader = new FileReader();
              reader.onloadend = () => {
                allFiles.push({
                  name: ofEntry.name,
                  lastModified: file.lastModified,
                  size: file.size,
                  webkitRelativePath: ofEntry.name,
                  text: () => reader.result as string,
                });
              };
              reader.readAsText(file);
            } catch (e) {
              // Skip unreadable files
            }
          }
          if (allFiles.length % 128 === 0) {
            progressCb(allFiles.length);
            await new Promise<void>((resolve) => setTimeout(resolve, 0));
          }
          check(signal, allFiles);
        }
        // Also process file entries directly
        for (const fe of fileEntries) {
          try {
            const file = await fe.file();
            const reader = new FileReader();
            reader.onloadend = () => {
              allFiles.push({
                name: fe.name,
                lastModified: file.lastModified,
                size: file.size,
                webkitRelativePath: fe.name,
                text: () => reader.result as string,
              });
            };
            reader.readAsText(file);
          } catch (e) {
            // Skip unreadable files
          }
        }
        name = "Drop target";
        count = allFiles.length;
        raw = allFiles;
        kind = "Folder";
        signal.throwIfAborted();
        const files = kind === "Manifest" ? raw : sorted(raw);
        if (!files.length) throw Error(unsupported);
        const reports = raw.filter((f) => /^(base|head)\.json$/i.test(f.name));
        onChange();
        choose(
          { kind, name, count, files, reports },
          files.find((f) => f.size <= maxManifest) ?? files[0],
        );
      } catch (e) {
        if (
          signal.aborted ||
          (e instanceof DOMException && e.name === "AbortError")
        )
          return;
        onChange();
        fail(
          e instanceof DOMException
            ? "Folder access unavailable. Use the alternate folder picker or select a manifest."
            : e instanceof Error
              ? e.message
              : "Cannot read this project.",
        );
      } finally {
        if (active.current === controller) stop();
        setBusy(false);
      }
    };
    const handleClick = () => {
      dropZone.click();
    };
    dropZone.addEventListener("dragover", handleDragOver);
    dropZone.addEventListener("dragleave", handleDragLeave);
    dropZone.addEventListener("drop", handleDrop);
    dropZone.addEventListener("click", handleClick);
    return () => {
      dropZone.removeEventListener("dragover", handleDragOver);
      dropZone.removeEventListener("dragleave", handleDragLeave);
      dropZone.removeEventListener("drop", handleDrop);
      dropZone.removeEventListener("click", handleClick);
    };
  }, []);
  return (
    <section className="importer">
      <div className="fileChoices">
        {types.map(({ title, icon: Icon, accept }, i) =>
          i === 0 && native ? (
            <button
              type="button"
              disabled={busy}
              key={title}
              onClick={() => void read("picker")}
            >
              <Icon />
              Project folder
            </button>
          ) : (
            <label key={title} className={busy ? "locked" : ""}>
              <Icon />
              {title}
              <input
                type="file"
                aria-label={
                  i === 2
                    ? "Or uv.lock, poetry.lock, requirements.txt or CycloneDX JSON"
                    : title
                }
                disabled={busy}
                accept={accept}
                multiple={i === 0}
                ref={(el) => {
                  if (el && i === 0) el.webkitdirectory = true;
                }}
                onChange={(e) => {
                  const el = e.currentTarget,
                    files = el.files;
                  if (files?.length)
                    void read(i === 0 ? files : files[0]).finally(() => {
                      el.value = "";
                    });
                }}
              />
            </label>
          ),
        )}
      </div>
      <div
        id="drop-zone"
        className={`drop-zone ${dragOver ? "drag-over" : ""}`}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            read("picker");
          }
        }}
      >
        <div>
          {native ? (
            <svg
              width="48"
              height="48"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth={2}
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4" />
              <polyline points="17 8 12 3 7 8" />
              <line x1="12" y1="3" x2="12" y2="15" />
            </svg>
          ) : (
            <svg
              width="48"
              height="48"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth={2}
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4" />
              <polyline points="17 8 12 3 7 8" />
              <line x1="12" y1="3" x2="12" y2="15" />
            </svg>
          )}
          <h3>Drag & drop a project folder here</h3>
          <p>{dragWarning}</p>
        </div>
      </div>
      {progress !== null && (
        <div className="line" role="status">
          Checking folder · {progress} entries visited
          <button type="button" onClick={stop}>
            Cancel
          </button>
        </div>
      )}
      {error && <p role="alert">{error}</p>}
      {native && (
        <label className="alternate">
          Alternate folder picker
          <input
            type="file"
            multiple
            aria-label="Alternate folder picker"
            disabled={busy}
            ref={(el) => {
              if (el) el.webkitdirectory = true;
            }}
            onChange={(e) => {
              const el = e.currentTarget;
              if (el.files?.length)
                void read(el.files).finally(() => {
                  el.value = "";
                });
            }}
            <small className="hint">{dragWarning}</small>
          />
        </label>
      )}
      <small>
        ZIP up to 250 MB · Manifest up to 20 MB. Only the selected manifest goes
        to the local server.
      </small>
    </section>
  );
}