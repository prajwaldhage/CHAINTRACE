import { explain, percentage, states, type Row, type Scan } from "./model";
import { evidenceLane } from "./paths";
import { planText, remediation } from "./remediation";

export type Reply = {
  text: string;
  source: string;
  index?: number;
  topic?: string;
};
export type Turn = Reply & {
  question: string;
  model?: "ollama" | "gemini";
  notice?: string;
};

const normalize = (s: string) => s.toLowerCase().replace(/[-_.]+/g, "-");
const label = (f: Row) => f.name + "@" + f.version + " / " + f.id;
const details = (f: Row) =>
  label(f) +
  " / " +
  f.status +
  " / " +
  (f.priority?.level ?? f.severity ?? "unrated");
function list(items: string[], limit = 12) {
  return (
    items.slice(0, limit).join("\n") +
    (items.length > limit
      ? "\nShowing " +
        limit +
        " of " +
        items.length +
        ". Narrow the question by package or advisory."
      : "")
  );
}

const verdictDefinitions: Record<string, string> = {
  unknown:
    "Unknown means the scan found a potential issue but lacks enough evidence to decide whether your application is exposed. It does not mean the package is safe or that exploitation is confirmed.",
  reachable:
    "Reachable means a recorded call path leads to the affected operation. A static path alone cannot show that the operation runs in production or receives untrusted input.",
  exposed:
    "Exposed means the review reports that external input can reach the affected operation. Check the supporting evidence and any reviewer assumptions.",
  dormant:
    "Dormant means no active route was established in the reviewed configuration. Changes to callers or settings can make the issue relevant again.",
  fixed:
    "Fixed means the review marks the issue as addressed. Verify the version actually deployed and retain evidence of the fix.",
};

function verdictExplanation(verdict: string, rows: Row[], scope: string) {
  const matches = rows.filter((r) => r.status === verdict);
  const lines = [
    verdictDefinitions[verdict],
    scope +
      ": " +
      matches.length +
      " of " +
      rows.length +
      " findings marked " +
      verdict +
      ".",
  ];
  if (matches.length && verdict === "unknown") {
    const reasons = new Map<string, number>();
    for (const row of matches) {
      const reason = row.rationale || row.reasonCode;
      if (reason) reasons.set(reason, (reasons.get(reason) ?? 0) + 1);
    }
    const top = [...reasons.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
    for (const [reason, count] of top) {
      lines.push(
        count +
          " of " +
          matches.length +
          " / " +
          (reason ===
          "No reviewed affected-operation mapping for this advisory."
            ? "The advisory has no reviewed mapping to the affected function or operation. The scan cannot trace calls to it."
            : reason),
      );
    }
    lines.push(
      "Open an Unknown finding in Risk Court to review its advisory and evidence. Use FixGuide to check available updates.",
    );
  }
  return lines.join("\n\n");
}

export function overview(data: Scan) {
  const { rows, gate, project, head } = data.report;
  const total = data.bom?.components.length;
  return (
    project +
    " / " +
    head +
    "\n" +
    (total === undefined ? "No inventory" : total + " packages") +
    " / " +
    rows.length +
    " findings / " +
    gate +
    " gate / " +
    (data.scanStatus ?? data.source) +
    "\n" +
    states
      .map((s) => rows.filter((r) => r.status === s).length + " " + s)
      .join(" / ")
  );
}

// Every lookup is scoped to the loaded scan. A package or advisory mentioned
// in a question takes precedence over the current selection.
export function respond(
  data: Scan,
  question: string,
  active: number,
  topic?: string,
): Reply {
  const { rows, gate, head, base, missing } = data.report;
  const inventory = data.bom?.components ?? [];
  const q = question.trim().toLowerCase();
  const tokens = q.match(/[a-z0-9]+(?:[._-][a-z0-9]+)*/g) ?? [];
  const terms = new Set(tokens.map(normalize));
  const names = [
    ...new Set([...inventory, ...rows].map((c) => normalize(c.name))),
  ];
  const named = names.filter((n) => terms.has(n));
  const explicitId = tokens.find((t) => /^(cve|ghsa|pysec)-/.test(t));
  const byId = rows.filter((r) =>
    [r.id, ...(r.aliases ?? [])].some((id) => terms.has(normalize(id))),
  );
  const report = (text: string, source = "Scan report"): Reply => ({
    text,
    source,
  });
  if (explicitId && !byId.length)
    return report(
      "I couldn't find " +
        explicitId.toUpperCase() +
        " among this revision's findings or aliases.",
    );
  if (named.length > 1 && !byId.length)
    return report(
      list(
        named.map(
          (n) =>
            n +
            " / " +
            rows.filter((r) => normalize(r.name) === n).length +
            " findings",
        ),
      ) + "\nChoose one package for a detailed follow-up.",
      "Inventory and findings",
    );
  if (!named.length && !byId.length) {
    const requested =
      /\b(?:fix|upgrade|patch|update|about)\s+([a-z0-9._-]+)(?:\?|$)/.exec(
        q,
      )?.[1] ??
      /\bis\s+([a-z0-9._-]+)\s+(?:present|installed|used|included)\b/.exec(
        q,
      )?.[1];
    if (
      requested &&
      !/^(this|it|that|them|all|me|scan|repo|project|selected|issue|finding|version|dependencies|packages|vulnerabilities|now|first|commands?|karu|kare|karo|karen|kaise)$/.test(
        requested,
      )
    )
      return report(
        "I couldn't match " +
          requested +
          " to this revision's package inventory or findings.",
        "ChainMap",
      );
  }
  const filter = states.find((s) => terms.has(s) || terms.has(s + "s"));
  const why = /\b(why|kyu|kyun|reasons?|explain)\b/.test(q);
  const fix =
    /\b(fix|fixes|upgrade|patch|remediate|remediation|command|commands|update|resolve|theek)\b/.test(
      q,
    );
  const group =
    /\b(all|which|list|count|many|total|kitne|kitni|kaun|sab|show me|findings|issues|vulnerabilities)\b/.test(
      q,
    );
  const specific = !!byId.length || !!named.length;
  const generic =
    /\b(repo|repository|project|scan|summary|summarize|overview|overall|dashboard|sabhi)\b/.test(
      q,
    );
  const context =
    !specific && !generic && (!group || /\b(its|it|that package)\b/.test(q))
      ? topic
      : undefined;
  const name = named[0] ?? context;
  if (
    named.length &&
    byId.length &&
    !byId.some((r) => normalize(r.name) === name)
  )
    return report(
      "The named package and advisory do not match the same recorded finding.",
      "Finding evidence",
    );
  const matched = byId.length
    ? byId.filter((r) => !name || normalize(r.name) === name)
    : rows.filter((r) => normalize(r.name) === name);
  const version = tokens.find((t) => /^\d+(?:\.\d+)+$/.test(t));
  if (
    specific &&
    version &&
    !matched.some((r) => r.version === version) &&
    !inventory.some((c) => normalize(c.name) === name && c.version === version)
  )
    return report(
      "No exact match for version " +
        version +
        " in the recorded findings for that request.",
      "Inventory and findings",
    );
  const candidates = matched.filter((r) => terms.has(normalize(r.version)));
  const narrowed = version && specific ? candidates : matched;
  const row =
    specific || context
      ? (narrowed.find((r) => r === rows[active]) ?? narrowed[0])
      : rows[active];
  function answer(text: string, source: string): Reply {
    return {
      text,
      source,
      index: row ? rows.indexOf(row) : undefined,
      topic: row ? normalize(row.name) : name,
    };
  }
  // Meaning questions should not fall through to the verdict-list shortcut.
  const definition =
    /\b(mean|means|meant|meaning|define|definition|matlab|mtlb|samjhao|kya (?:hai|hain|hota))\b/.test(
      q,
    ) ||
    /\b(?:what (?:is|are)|what's|explain)\s+(?:(?:a|an|the)\s+)?(?:unknowns?|reachable|exposed|dormant|fixed)\b/.test(
      q,
    );
  if (filter && definition) {
    const scope = specific
      ? name || row?.name || "Matching records"
      : data.report.project;
    return report(
      verdictExplanation(filter, specific ? narrowed : rows, scope),
      "Verdict explained",
    );
  }
  if (
    !specific &&
    /\b(merge|gate|release|deploy|ship|block|blocked)\b/.test(q)
  ) {
    const blockers = rows.filter((r) => r.status === "exposed" || r.awake);
    return report(
      "Saved gate: " +
        gate +
        ". " +
        blockers.length +
        " exposed or newly active findings, " +
        missing.length +
        " missing baseline records. Scan: " +
        (data.scanStatus ?? data.source) +
        ".\n" +
        (blockers.length ? list(blockers.map(details)) : overview(data)) +
        "\nReview outstanding evidence in MergeGuard before release.",
      "MergeGuard",
    );
  }
  if (
    !specific &&
    /\b(baseline|base|compare|changed|changes|diff|awakening)\b/.test(q) &&
    !/\b(it|this|its)\b/.test(q)
  ) {
    if (base === "No baseline")
      return report(
        "No baseline is saved for " +
          head +
          ". Choose a previous scan in Evidence paths to preview a comparison.",
        "Revision report",
      );
    const changes = rows.filter((r) => r.previous !== r.status);
    return report(
      base +
        " -> " +
        head +
        ". " +
        changes.length +
        " changed or new findings. " +
        missing.length +
        " missing from Head. Missing evidence does not establish a fix.\n" +
        list(
          changes.map((r) => label(r) + " / " + r.previous + " -> " + r.status),
        ),
      "Revision report",
    );
  }
  if (
    !specific &&
    /\b(coverage|limitations|skipped|parsed|manifest|diagnostics|language|files)\b/.test(
      q,
    ) &&
    !q.includes(".py")
  ) {
    const d = data.diagnostics;
    return report(
      "Manifest: " +
        (data.snapshot?.manifestPath || data.manifestName || "unrecorded") +
        ".\n" +
        (d
          ? d.parsed +
            " Python files parsed, " +
            d.skipped +
            " skipped, " +
            d.paths +
            " paths. " +
            d.classified +
            " of " +
            d.findings +
            " findings classified.\n" +
            list(
              (d.limitations ?? []).map(
                (x) => x.file + ":" + x.line + " / " + x.construct,
              ),
              5,
            )
          : "No analysis coverage was supplied."),
      "ReachEngine",
    );
  }
  const file = tokens.find((t) => t.endsWith(".py"));
  const pathMatches = rows.filter(
    (r) =>
      r.reachability === "static_path" &&
      r.path.some((p) =>
        tokens.some(
          (t) => t.includes(".") && t.length > 3 && p.toLowerCase().includes(t),
        ),
      ),
  );
  if (file || (!specific && pathMatches.length)) {
    return report(
      pathMatches.length
        ? list(pathMatches.map((r) => label(r) + "\n" + r.path.join(" -> ")))
        : "No recorded static path matches this reference. The scan may not cover the whole file.",
      "Evidence paths",
    );
  }
  if (
    !specific &&
    !context &&
    /\b(kev|exploited|epss|cvss)\b/.test(q) &&
    (group || terms.has("highest"))
  ) {
    if (/\b(kev|exploited)\b/.test(q)) {
      const listed = rows.filter((r) => r.kev === true);
      return report(
        listed.length +
          " KEV-listed findings. " +
          rows.filter((r) => r.kev == null).length +
          " without KEV data.\n" +
          list(listed.map(details)),
        "Finding intelligence",
      );
    }
    const field = terms.has("epss") ? "epss" : "cvss";
    const ranked = rows
      .filter((r) => r[field] != null)
      .sort((a, b) => b[field]! - a[field]!);
    return report(
      ranked.length +
        " findings with " +
        field.toUpperCase() +
        " data, highest first.\n" +
        list(
          ranked.map(
            (r) =>
              label(r) +
              " / " +
              (field === "epss" ? percentage(r.epss!) : r.cvss),
          ),
        ),
      "Finding intelligence",
    );
  }
  if (!specific && !filter && /\b(paths|traces|functions|symbols)\b/.test(q)) {
    const recorded = rows.filter(
      (r) => evidenceLane(data, "Head", r).steps.length,
    );
    return report(
      recorded.length +
        " findings with recorded sequences.\n" +
        list(recorded.map((r) => label(r) + "\n" + r.path.join(" -> "))),
      "Evidence paths",
    );
  }
  if (filter && why && !specific && !/\b(it|this|its|selected)\b/.test(q)) {
    const subset = rows.filter((r) => r.status === filter);
    const reasons = new Map<string, number>();
    for (const r of subset) {
      const reason = r.rationale || r.reasonCode || "No reason recorded";
      reasons.set(reason, (reasons.get(reason) ?? 0) + 1);
    }
    return report(
      subset.length +
        " " +
        filter +
        " findings.\n" +
        list(Array.from(reasons, ([reason, n]) => n + " / " + reason)),
      "Recorded reasons",
    );
  }
  if (
    !specific &&
    !context &&
    /\b(risky|most|affected|vulnerable|top)\b/.test(q) &&
    /\b(packages|dependencies|libraries)\b/.test(q)
  ) {
    const count = new Map<string, number>();
    for (const r of rows)
      if (r.status !== "fixed") {
        const key = r.name + "@" + r.version;
        count.set(key, (count.get(key) ?? 0) + 1);
      }
    return report(
      count.size +
        " packages with open findings, by count:\n" +
        list(
          [...count]
            .sort((a, b) => b[1] - a[1])
            .map(([pkg, n]) => pkg + " / " + n),
        ),
      "Scan report",
    );
  }
  if (
    !specific &&
    !context &&
    !/\b(top|risk|urgent|priority|critical|prioritize|first)\b/.test(q) &&
    /\b(packages|dependencies|inventory|libraries|manifest|deps)\b/.test(q) &&
    !filter &&
    !fix
  ) {
    return report(
      data.bom
        ? inventory.length +
            " inventory packages. " +
            (data.bom.dependencies ?? []).reduce(
              (n, d) => n + d.dependsOn.length,
              0,
            ) +
            " recorded package links.\n" +
            list(
              inventory.map((c) => c.name + "@" + (c.version ?? "unpinned")),
              30,
            )
        : "No dependency inventory was supplied.",
      "ChainMap",
    );
  }
  if (
    !specific &&
    (/\b(top|prioritize|prioritise|first|highest|urgent|critical|riskiest)\b/.test(
      q,
    ) ||
      (fix && generic))
  ) {
    const items = rows.filter(
      (r) =>
        r.status !== "fixed" &&
        (!terms.has("critical") ||
          [r.priority?.level, r.severity].some(
            (level) => level?.toLowerCase() === "critical",
          )),
    );
    return report(
      items.length
        ? items.length +
            " matching open findings in the saved priority order:\n" +
            list(
              items.map(
                (r) =>
                  details(r) + (r.upgrade ? " / candidate " + r.upgrade : ""),
              ),
              8,
            )
        : "No matching open findings in this scan.",
      "Priority queue",
    );
  }
  if (
    filter &&
    (group || (!specific && !why && !/\b(it|this|its)\b/.test(q)))
  ) {
    const subset = (specific || context ? narrowed : rows).filter(
      (r) => r.status === filter,
    );
    return report(
      subset.length +
        " " +
        filter +
        " findings" +
        (name ? " for " + name : "") +
        ".\n" +
        list(subset.map(details)),
      "Verdict counts",
    );
  }
  if (
    !specific &&
    !context &&
    group &&
    !filter &&
    /\b(fix|fixes|upgrade|upgrades|patches|updates)\b/.test(q)
  ) {
    const open = rows.filter((r) => r.status !== "fixed");
    return report(
      open.filter((r) => r.upgrade).length +
        " of " +
        open.length +
        " open findings have a candidate. Verify compatibility per advisory.\n" +
        list(open.map((r) => label(r) + " / " + (r.upgrade ?? "no candidate"))),
      "FixGuide",
    );
  }
  if (
    !specific &&
    !context &&
    !filter &&
    (generic ||
      (group &&
        !/\b(path|trace|flow|score|cvss|epss|fix|commands?|parents?)\b/.test(
          q,
        )) ||
      /^(hi|hey|hello|help|namaste)\b/.test(q))
  )
    return report(overview(data));
  if (
    !specific &&
    !context &&
    /\b(package|dependency|library)\s+[a-z0-9_-]+/.test(q) &&
    !/\b(this|selected|current|it)\b/.test(q)
  )
    return report(
      "I couldn't match that package to this inventory. Ask for a package list or paste the advisory ID.",
      "ChainMap",
    );
  if (name && !row) {
    const versions = inventory
      .filter((c) => normalize(c.name) === name)
      .map((c) => c.version || "unpinned");
    return answer(
      name +
        " / " +
        versions.join(", ") +
        ". No finding was recorded for this package in this scan. Scan status: " +
        (data.scanStatus ?? data.source) +
        ".",
      "ChainMap",
    );
  }
  if (!row)
    return report(
      overview(data) +
        "\nSelect a recorded finding for details or ask about inventory and coverage.",
    );
  const ref = label(row);
  if (fix && row.status === "fixed")
    return answer(
      ref +
        " is already marked fixed. Confirm the installed version and rerun the project tests.",
      "FixGuide",
    );
  if (fix)
    return answer(
      ref +
        "\n" +
        explain(row, "fix") +
        "\n\n" +
        planText(
          remediation(
            data,
            row,
            terms.has("poetry")
              ? "poetry"
              : terms.has("uv")
                ? "uv"
                : terms.has("pip")
                  ? "pip"
                  : undefined,
          ),
        ),
      "FixGuide",
    );
  if (/\b(versions?|installed)\b/.test(q) && !why)
    return answer(
      ref +
        "\nScanned version " +
        row.version +
        ". " +
        (row.upgrade
          ? "Candidate " + row.upgrade + "."
          : "No candidate supplied."),
      "Package version",
    );
  if (/\b(cvss|epss|kev|severity|probability|cve|score|priority)\b/.test(q)) {
    return answer(
      ref +
        "\nCVSS " +
        (row.cvss ?? "unavailable") +
        " / EPSS " +
        (row.epss == null ? "unavailable" : percentage(row.epss)) +
        " / KEV " +
        (row.kev == null ? "unavailable" : row.kev ? "listed" : "not listed") +
        "\n" +
        explain(row, "priority") +
        "\n" +
        (row.aliases ?? []).join(", "),
      "Finding intelligence",
    );
  }
  if (
    /\b(depends|uses|requires|parents?|dependencies|transitive|direct|dependency|chainmap)\b/.test(
      q,
    )
  ) {
    const c = inventory.find(
      (c) =>
        normalize(c.name) === normalize(row.name) && c.version === row.version,
    );
    const deps = data.bom?.dependencies ?? [];
    return answer(
      c
        ? ref +
            "\nDeclared parents: " +
            (deps
              .filter((d) => d.dependsOn.includes(c.purl))
              .map((d) => d.ref)
              .join(", ") || "none recorded") +
            "\nDependencies: " +
            (deps.find((d) => d.ref === c.purl)?.dependsOn.join(", ") ||
              "none recorded")
        : "No inventory record matches " + ref + ".",
      "ChainMap",
    );
  }
  if (
    /\b(path|trace|flow|file|function|code|where|evidence|kahan|symbol)\b/.test(
      q,
    )
  ) {
    const lane = evidenceLane(data, "Head", row);
    return answer(
      ref +
        "\n" +
        lane.kind +
        ". " +
        lane.steps.map((s) => s.label).join(" -> ") +
        "\n" +
        (row.rationale ?? "") +
        (row.dataFlow ? "\nInput assessment: " + row.dataFlow : ""),
      "Evidence paths",
    );
  }
  if (/\b(change|changed|wake|previous)\b/.test(q))
    return answer(ref + "\n" + explain(row, "change"), "Revision report");
  if (
    why ||
    filter ||
    /\b(verdict|status|risk|finding|issue|it|this|details|batao|explain)\b/.test(
      q,
    ) ||
    specific
  ) {
    return answer(
      ref +
        " / " +
        row.status +
        ".\n" +
        (row.rationale || row.path.join(" -> ") || "No explanation recorded.") +
        (row.path[0] === "OSV package match" && row.rationale && row.path[1]
          ? "\n" + row.path[1]
          : "") +
        (narrowed.length > 1
          ? "\n" +
            narrowed.length +
            " matching findings. Showing " +
            row.id +
            ".\n" +
            list(narrowed.filter((r) => r !== row).map(details), 5)
          : ""),
      "Finding evidence",
    );
  }
  return report(
    "I can't establish that from " +
      data.report.project +
      " at " +
      head +
      ". Ask about a package, advisory, recorded path, fix, revision changes or scan coverage. I can only see saved scan evidence.",
    "Scope",
  );
}
