import fs from 'node:fs';
import path from 'node:path';
import { inPlace } from '../diff.js';
import { HttpError, rootOf } from './repo.js';

// ponytail: 1 GB as GitHub counts it, checked before the download and not during it. Make it a setting if people need larger ones.
const MAX_SIZE_KB = 1024 * 1024;
const ORIGIN = 'refs/remotes/origin/';
// On Windows, Node looks for `git` in the working directory first, so a program of that name in a repository must not be written there.
const CHECKED_OUT = '/*\n!/[gG][iI][tT].[eE][xX][eE]\n!/[gG][iI][tT].[cC][oO][mM]\n';

/**
 * Where the copy of a GitHub repository is. Throws unless that is the place that its registry entry names and no
 * link leads elsewhere: what is there gets overwritten and deleted.
 */
export function copyPath(dataDir, repo) {
  const root = path.join(dataDir, 'clones', repo.id);
  const linked = () => fs.lstatSync(root, { throwIfNoEntry: false }) && !inPlace(fs.realpathSync.native(dataDir), path.join('clones', repo.id));
  if (!/^[0-9a-f]{16}$/.test(repo.id) || path.relative(root, repo.path) !== '' || linked()) {
    throw new HttpError(409, "the registered path is not the dashboard's own copy of this repository, so it was left alone");
  }
  return root;
}

/** True after the first complete download: a new repository has a branch in HEAD, and checkOut() puts a commit there. */
export function hasCopy(root) {
  try {
    return /^[0-9a-f]{40,64}\s*$/.test(fs.readFileSync(path.join(root, '.git', 'HEAD'), 'utf8'));
  } catch {
    return false;
  }
}

/** Also asks git, which would use a repository around the copy if the copy itself is damaged. */
const isWhole = (root) => hasCopy(root) && rootOf(root) === fs.realpathSync.native(root);

/** The root of the copy, to read from. */
export function openCopy(dataDir, repo) {
  const root = copyPath(dataDir, repo);
  if (!hasCopy(root)) throw new HttpError(409, 'this repository has not been downloaded yet; its first review or secrets scan downloads it');
  if (!isWhole(root)) throw new HttpError(409, 'the copy of this repository is damaged; its next review or secrets scan downloads it again');
  return root;
}

const remove = (root) => fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });

/** Check out `ref` detached and discard everything else in the working tree. */
export async function checkOut(github, root, ref) {
  // Left behind when git was stopped. Only one run at a time uses the copy.
  fs.rmSync(path.join(root, '.git', 'index.lock'), { force: true });
  await github.git(root, ['checkout', '--quiet', '--force', '--detach', ref, '--']);
  await github.git(root, ['clean', '--quiet', '-ffdx']);
}

export const remoteBranch = (name) => ORIGIN + name;
export const pullRef = (number) => `refs/opencant/pull-${number}`;

/**
 * Download the copy, or bring it up to date, and check out the default branch.
 * With a `base` branch and the `number` of a pull request, their commits are fetched as well.
 */
export async function updateCopy(github, root, { fullName, defaultBranch, sizeKb }, { base, number }, onProgress) {
  if (sizeKb > MAX_SIZE_KB) throw new HttpError(413, `${fullName} is ${(sizeKb / MAX_SIZE_KB).toFixed(1)} GB on GitHub, and the dashboard downloads at most 1 GB`);
  const first = !isWhole(root);
  onProgress(`${first ? 'Downloading' : 'Updating'} ${fullName}…`);
  const branches = new Set([defaultBranch, base ?? defaultBranch]);
  const refspecs = ['+refs/tags/*:refs/tags/*', ...[...branches].map((name) => `+refs/heads/${name}:${remoteBranch(name)}`)];
  if (number) refspecs.push(`+refs/pull/${number}/head:${pullRef(number)}`);
  try {
    if (first) {
      remove(root);
      fs.mkdirSync(root, { recursive: true, mode: 0o700 });
      // Not `git clone`: it would store the address and need other options than a refresh.
      await github.git(root, ['init', '--quiet', '--template=']);
      fs.mkdirSync(path.join(root, '.git', 'info'), { recursive: true });
      fs.writeFileSync(path.join(root, '.git', 'info', 'sparse-checkout'), CHECKED_OUT);
    }
    await github.fetchInto(root, fullName, refspecs);
    await checkOut(github, root, remoteBranch(defaultBranch));
  } catch (err) {
    try {
      if (first) remove(root);
    } catch {
      // The next attempt removes it.
    }
    throw err;
  }
}

/** Delete the copy. Nothing happens when there is none. */
// ponytail: blocks the server until every file is gone. Move the directory aside first if that takes too long.
export const removeCopy = (dataDir, repo) => remove(copyPath(dataDir, repo));
