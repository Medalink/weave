export const version = "0.2.0";

const number = "(0|[1-9][0-9]*)";
const versionPattern = new RegExp(`^${number}[.]${number}[.]${number}(?:-(dev|beta))?$`);

function order(version) {
  const match = typeof version === "string" && version.match(versionPattern);
  if (!match) throw new Error(`Invalid version ${version}. Use X.Y.Z, X.Y.Z-beta (bump the patch for each beta build, never -beta.N) or 0.0.0-dev.`);
  const [, major, minor, patch, channel] = match;
  return [major, minor, patch, channel === "dev" ? 0 : channel === "beta" ? 1 : 2].map(BigInt);
}

export function compareVersions(left, right) {
  const a = order(left);
  const b = order(right);
  const i = a.findIndex((part, index) => part !== b[index]);
  return i < 0 ? 0 : a[i] > b[i] ? 1 : -1;
}

export function readRelease(data, app) {
  if (!app || data?.app !== app) throw new Error(`Expected the release feed for ${app}.`);
  if (!Array.isArray(data.history)) throw new Error("Include a release history, newest first.");
  let newer;
  for (const { version, notes } of [data, ...data.history]) {
    order(version);
    if (newer && compareVersions(newer, version) <= 0) throw new Error(`${newer} must be newer than ${version}.`);
    if (!Array.isArray(notes) || !notes.length || notes.some(line => typeof line !== "string" || !line.trim())) {
      throw new Error(`Write release notes for ${version}.`);
    }
    newer = version;
  }
  return data;
}

export async function fetchRelease(app, url = "./release.json") {
  const response = await fetch(url, { cache: "no-store", signal: AbortSignal.timeout(10000) });
  if (!response.ok) throw new Error(`Release feed returned HTTP ${response.status}.`);
  return readRelease(await response.json(), app);
}

export async function webUpdate(current, url) {
  const next = await fetchRelease(current.app, url);
  if (compareVersions(next.version, current.version) <= 0) return null;
  if (!current.version.includes("-") && next.version.includes("-")) return null;
  return { version: next.version, notes: next.notes, history: next.history, apply: () => location.reload() };
}
