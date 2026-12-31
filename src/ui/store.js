import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const MAX_RUNS = 50;
const RUN_ID = /^\d{8}T\d{9}Z-[0-9a-f]{8}$/;

/** The per-user directory that holds the registry and the runs. */
export function dataDir(env = process.env) {
  if (env.OPENCANT_HOME) return path.resolve(env.OPENCANT_HOME);
  if (process.platform === 'win32') return path.join(env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'opencant');
  return path.join(env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'opencant');
}

/** Write a temporary file next to `file`, then rename it into place, so a crash cannot leave half a file. */
export function writeAtomic(file, text, mode = 0o666) {
  const temp = `${file}.${randomBytes(4).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(temp, text, { flag: 'wx', mode });
    fs.renameSync(temp, file);
  } catch (err) {
    fs.rmSync(temp, { force: true });
    throw err;
  }
}

/** The parsed file, or undefined when it is missing or corrupt. A corrupt file is renamed aside. */
function readJson(file, isValid) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    // Any other error must not pass for an empty file, which the next write would make true.
    if (err.code === 'ENOENT') return undefined;
    throw err;
  }
  try {
    const value = JSON.parse(text);
    if (isValid(value)) return value;
  } catch {
    // Not JSON.
  }
  fs.renameSync(file, `${file}.corrupt-${Date.now()}`);
  return undefined;
}

export const repoId = (root) => createHash('sha256').update(root).digest('hex').slice(0, 16);

/** Sorts by start time, because the time comes first. */
export const newRunId = () => `${new Date().toISOString().replace(/[-:.]/g, '')}-${randomBytes(4).toString('hex')}`;

/**
 * The registry and the runs under `dir`.
 * ponytail: every call reads the disk, with no cache and no lock between processes. Two servers
 * on one data directory can lose each other's changes. Add a lock file if people run several.
 */
export function openStore(dir) {
  // Finished runs whose file could not be written, by id. They are served from here until the server stops.
  const unsaved = new Map();
  const reposFile = path.join(dir, 'repos.json');
  const runDir = (repo) => path.join(dir, 'runs', repo);
  const runFile = (repo, id) => path.join(runDir(repo), `${id}.json`);

  // Findings describe private code, so on shared machines only the owner may read them.
  const save = (file, value) => {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    writeAtomic(file, JSON.stringify(value, null, 2), 0o600);
  };
  const readDir = (name) => {
    try {
      return fs.readdirSync(name, { withFileTypes: true });
    } catch (err) {
      if (err.code === 'ENOENT') return [];
      throw err;
    }
  };

  const listRepos = () =>
    readJson(reposFile, (v) => Array.isArray(v) && v.every((r) => typeof r?.id === 'string' && typeof r.path === 'string' && typeof r.name === 'string')) ?? [];
  const saveRepos = (repos) => save(reposFile, repos);

  /** Run ids of one repository, newest first. */
  const runIds = (repo) =>
    readDir(runDir(repo))
      .filter((entry) => entry.isFile() && entry.name.endsWith('.json'))
      .map((entry) => entry.name.slice(0, -'.json'.length))
      .filter((id) => RUN_ID.test(id))
      .sort()
      .reverse();

  /** `repo` must be a registered id. `id` can be any text. */
  const readRun = (repo, id) =>
    unsaved.get(`${repo}/${id}`) ??
    (RUN_ID.test(id) ? readJson(runFile(repo, id), (v) => v?.id === id && [v.findings, v.skipped, v.errors, v.progress].every(Array.isArray)) : undefined);

  /** The runs of one repository, newest first, each read only when asked for. */
  function* runs(repo) {
    for (const id of runIds(repo)) {
      const run = readRun(repo, id);
      if (run) yield run;
    }
  }

  /** Delete the runs past the cap, except the newest completed one of each kind: the current findings come from those. */
  function prune(repo) {
    const old = runIds(repo).slice(MAX_RUNS);
    if (!old.length) return;
    const newest = new Map();
    for (const run of runs(repo)) if (run.status === 'done' && !newest.has(run.kind)) newest.set(run.kind, run.id);
    const keep = [...newest.values()];
    for (const id of old) {
      if (keep.includes(id)) continue;
      try {
        fs.rmSync(runFile(repo, id), { force: true });
        unsaved.delete(`${repo}/${id}`);
      } catch {
        // Held open by another program. The run just saved is safe, and the next save tries again.
      }
    }
  }

  function saveRun(run) {
    save(runFile(run.repoId, run.id), run);
    prune(run.repoId);
  }

  return {
    listRepos,
    saveRepos,
    updateRepo: (id, fields) => saveRepos(listRepos().map((r) => (r.id === id ? { ...r, ...fields } : r))),
    readRun,
    runs,
    saveRun,
    /** Keep a finished run in memory. Its file, written when it started, still says it is running. */
    keepRun: (run) => unsaved.set(`${run.repoId}/${run.id}`, run),
    /** Mark runs a stopped server left behind. */
    failInterrupted() {
      for (const repo of readDir(path.join(dir, 'runs')).filter((entry) => entry.isDirectory())) {
        for (const run of runs(repo.name)) {
          if (run.status === 'running') saveRun({ ...run, status: 'failed', errors: [...run.errors, 'The server stopped during this run.'] });
        }
      }
    },
  };
}
