// Zero-dependency CLI subcommands for Trooth Semanto v3 Official Records:
//   semanto check <url> [--ask "<question>"] [--pillars security,policies]
//   semanto diff <url> [--pillars security,policies] [--no-fail]

export async function runSemantoV3Subcommand(sub, rest) {
  const url = rest.find((a) => !a.startsWith("-")) || "";
  if (!url) {
    console.error(`Usage: semanto ${sub} <https://url> [--pillars security,policies]${sub === "check" ? ' [--ask "question"]' : ""}`);
    process.exit(2);
  }
  const getFlag = (name, fallback = "") => {
    const idx = rest.indexOf(name);
    return idx >= 0 && rest[idx + 1] ? rest[idx + 1] : fallback;
  };
  const origin = (process.env.TROOTH_ORIGIN || "https://trooth.co").replace(/\/$/, "");
  const pillars = getFlag("--pillars", "security,policies,product_features").split(",").map((s) => s.trim()).filter(Boolean);

  if (sub === "diff") {
    const failOnBlock = !rest.includes("--no-fail");
    const res = await fetch(`${origin}/api/semanto/v3/diff`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ url, pillars, failOnBlock }),
    });
    const data = await res.json().catch(() => ({}));
    const gate = res.headers.get("x-semanto-diff-gate") || data?.diff?.gate_decision || "UNKNOWN";
    console.log(JSON.stringify({ domain: data.domain || url, gate, has_published_baseline: Boolean(data.has_published_baseline), candidate_merkle_root: data.candidate_merkle_root || null, findings: data.diff?.findings || [] }, null, 2));
    if (res.status === 409 || !res.ok) process.exit(1);
    return;
  }

  const ask = getFlag("--ask", "");
  if (ask) {
    const qs = new URLSearchParams({ url, q: ask });
    const res = await fetch(`${origin}/api/semanto/v3/verdict?${qs.toString()}`, { headers: { Accept: "application/json" } });
    const data = await res.json().catch(() => ({}));
    console.log(JSON.stringify({ verdict: data.verdict, source: res.headers.get("x-semanto-source") || data.source, domain: data.domain, merkle_root: data.kernel_merkle_root || null, unit: data.payload?.unit?.statement || null, reason: data.reason || null }, null, 2));
    if (!res.ok) process.exit(1);
    return;
  }

  const res = await fetch(`${origin}/api/semanto/v3/compiler`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ url, pillars: [pillars[0] || "security"], previewMode: true }),
  });
  const data = await res.json().catch(() => ({}));
  console.log(JSON.stringify({ domain: data.domain || url, confirmed: data.audit?.units_confirmed ?? 0, refuted: data.audit?.units_refuted ?? 0, traps_sealed: data.audit?.traps_sealed ?? 0, merkle_root: data.kernel?.merkle_root || null, silence_traps: data.audit?.silence_traps || [] }, null, 2));
  if (!res.ok) process.exit(1);
}
