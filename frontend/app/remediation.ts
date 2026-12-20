import type { Row, Scan } from "./model";
import { coordinate } from "./network";

export const managers = {
  inspect: "Inspect only",
  pip: "pip",
  uv: "uv",
  poetry: "Poetry",
};
export type Manager = keyof typeof managers;

export function detectManager(data: Scan): Manager {
  const name = data.manifestName?.toLowerCase();
  if (name === "uv.lock") return "uv";
  if (name === "poetry.lock") return "poetry";
  if (name === "requirements.txt") return "pip";
  return "inspect";
}

export function parentsOf(data: Scan, row: Row) {
  const refs = data.bom?.components.filter(
    (c) =>
      c.version &&
      coordinate(c.name, c.version) === coordinate(row.name, row.version),
  );
  if (refs?.length !== 1) return [];
  return (data.bom?.dependencies ?? [])
    .filter((d) => d.dependsOn.includes(refs[0].purl))
    .map((d) => d.ref);
}

type Stage = { title: string; note: string; commands: string[] };

// Never interpolate free-form advisory text, paths or uploaded shell fragments.
export function remediation(
  data: Scan,
  row: Row,
  manager = detectManager(data),
): Stage[] {
  if (data.source === "Fictional demo")
    return [
      {
        title: "Practice review",
        note: "These example packages are fictional. Use a real repository scan to generate installation commands.",
        commands: [],
      },
    ];
  if (
    !/^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/.test(row.name) ||
    row.name.length > 200
  )
    return [
      {
        title: "Check package identity",
        note: "A valid Python package name is required for terminal commands.",
        commands: [],
      },
    ];

  const name = row.name.toLowerCase().replace(/[-_.]+/g, "-");
  const version = row.upgrade;
  const candidate =
    row.status !== "fixed" &&
    version &&
    version.length <= 100 &&
    /^[0-9][a-zA-Z0-9.+_-]*$/.test(version)
      ? version
      : undefined;
  const target = candidate ? name + "==" + candidate : undefined;
  const siblings = data.report.rows.filter(
    (r) =>
      r.status !== "fixed" &&
      coordinate(r.name, r.version) === coordinate(name, row.version),
  );
  const caution =
    siblings.length > 1
      ? "Check all " +
        siblings.length +
        " open findings for this version before choosing a release. "
      : "";
  const inspect =
    manager === "poetry"
      ? ["poetry show " + name]
      : manager === "uv"
        ? ["uv tree --invert --package " + name + " --locked"]
        : ["python -m pip show " + name];
  const stages: Stage[] = [
    {
      title: "Inspect the dependency",
      note:
        "Use a trusted checkout and an isolated project environment. Check the selected revision and package source first. " +
        caution,
      commands:
        manager === "inspect"
          ? [
              ...inspect,
              "git ls-files -- requirements.txt pyproject.toml uv.lock poetry.lock",
            ]
          : inspect,
    },
  ];
  if (!target) {
    stages.push({
      title: "Verify before changing anything",
      note:
        row.status === "fixed"
          ? "The finding is marked fixed. Verify the deployed version and rerun tests."
          : "No usable candidate release is recorded. Check the advisory and project constraints before updating.",
      commands: [],
    });
    return stages;
  }
  if (manager === "inspect") {
    stages.push({
      title: "Identify the package manager",
      note:
        "Candidate " +
        candidate +
        ". The scanned file does not establish a package manager. Choose the one used by the source project in FixGuide. Regenerate any SBOM after updating the source.",
      commands: [],
    });
    return stages;
  }
  const constraints = parentsOf(data, row).length
    ? "Review the declaring parent's constraints. If blocked, update the parent first. Avoid adding a transitive package as a direct dependency. "
    : "Review the direct dependency constraint and adjust it if it excludes the candidate. ";
  const pin = '"' + target + '"';
  const requirements = data.manifestName === "requirements.txt";
  const verify = ["python -m pip show " + name, "python -m pip check"];
  if (manager === "pip") {
    stages.push(
      {
        title: "Preview the resolution",
        note:
          constraints +
          (requirements
            ? "If directly pinned, edit the matching line in requirements.txt to " +
              target +
              " on a branch first. Regenerate generated files with their original tool."
            : "Update the source declaration for " +
              target +
              " if appropriate. A pip install alone will not persist the change."),
        commands: [
          "python -m pip install --dry-run --upgrade " +
            pin +
            (requirements ? " -r requirements.txt" : ""),
        ],
      },
      {
        title: "Apply the reviewed update",
        note: "Only proceed if the proposed versions and the source diff match your project.",
        commands: [
          requirements
            ? "python -m pip install -r requirements.txt"
            : "python -m pip install --upgrade " + pin,
        ],
      },
    );
  } else if (manager === "uv") {
    stages.push(
      {
        title: "Resolve the candidate",
        note:
          constraints + "Review the resulting lockfile diff before syncing.",
        commands: [
          "uv lock --upgrade-package " + pin,
          "git diff -- pyproject.toml uv.lock",
        ],
      },
      {
        title: "Sync the reviewed lockfile",
        note: "Use the project's uv environment.",
        commands: ["uv sync --locked"],
      },
    );
    verify.splice(
      0,
      verify.length,
      "uv tree --locked --package " + name,
      "uv pip check",
    );
  } else {
    stages.push(
      {
        title: "Preview the resolution",
        note:
          constraints +
          "Check that Poetry proposes a compatible version covering " +
          candidate +
          ". Update a direct pin in pyproject.toml first if required.",
        commands: ["poetry update " + name + " --dry-run"],
      },
      {
        title: "Apply the reviewed update",
        note: "Review the resolved version and lockfile diff.",
        commands: [
          "poetry update " + name,
          "git diff -- pyproject.toml poetry.lock",
        ],
      },
    );
    verify.splice(0, verify.length, "poetry show " + name, "poetry check");
  }
  const prefix =
    manager === "uv"
      ? "uv run --locked "
      : manager === "poetry"
        ? "poetry run "
        : "";
  stages.push({
    title: "Verify the result",
    note: "Confirm the resolved version, then run your project tests. The last command assumes pytest is configured. Rebuild the scanned artifact and upload the new revision to ChainTrace.",
    commands: [...verify, prefix + "python -m pytest"],
  });
  return stages;
}

export function planText(stages: Stage[]) {
  return stages
    .map((s, i) =>
      [String(i + 1) + ". " + s.title, s.note, ...s.commands].join("\n"),
    )
    .join("\n\n");
}
