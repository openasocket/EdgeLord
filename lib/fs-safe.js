'use strict';
// Zero-dependency filesystem safety primitives: symlink rejection, bounded O_NOFOLLOW reads,
// unpredictable O_EXCL atomic writes, safe staged tree copies, and plain JSON object validation.

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const DARWIN_SYSTEM_SYMLINKS = new Set(['/var', '/tmp', '/etc']);

function getHomeDir(env = process.env) {
  const safeEnv = env || process.env;
  return (safeEnv && (safeEnv.HOME || safeEnv.USERPROFILE)) || os.homedir();
}

function resolveCrewConfigDir(env = process.env) {
  const safeEnv = env || process.env;
  const raw = typeof safeEnv.CREW_CONFIG_DIR === 'string' ? safeEnv.CREW_CONFIG_DIR.trim() : '';
  if (raw) return path.resolve(raw);
  return path.join(getHomeDir(safeEnv), '.config', 'crew');
}

function assertNotSymlinkIfExists(targetPath, label = 'path') {
  if (typeof targetPath !== 'string' || !targetPath.trim()) {
    throw new Error(`Invalid path for ${label}`);
  }
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlink at ${label}: ${targetPath}`);
  }
  return st;
}

function assertNoAncestorSymlinks(targetPath, label = 'path', stopDir = null) {
  if (typeof targetPath !== 'string' || !targetPath.trim()) {
    throw new Error(`Invalid path for ${label}`);
  }
  const resolved = path.resolve(targetPath);
  const parsedRoot = path.parse(resolved).root;
  let startDir = parsedRoot;

  if (typeof stopDir === 'string' && stopDir.trim()) {
    const resolvedStop = path.resolve(stopDir);
    const rel = path.relative(resolvedStop, resolved);
    if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {
      startDir = resolvedStop;
    }
  }

  const steps = [];
  if (startDir === resolved) {
    steps.push(resolved);
  } else {
    const relFromStart = path.relative(startDir, resolved);
    const parts = relFromStart ? relFromStart.split(path.sep).filter(Boolean) : [];
    let current = startDir;
    steps.push(current);
    for (const part of parts) {
      current = path.join(current, part);
      steps.push(current);
    }
  }

  for (const step of steps) {
    const isLeaf = step === resolved;
    if (process.platform === 'darwin' && !isLeaf && DARWIN_SYSTEM_SYMLINKS.has(step)) {
      continue;
    }
    let st;
    try {
      st = fs.lstatSync(step);
    } catch (err) {
      if (err && err.code === 'ENOENT') break;
      throw err;
    }
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing symlink at ${label}: ${step}`);
    }
  }
}

const DEFAULT_MAX_TREE_DEPTH = 64;
const DEFAULT_MAX_TREE_ENTRIES = 50000;

function assertNoSymlinksInTree(rootPath, label = 'directory tree', options = {}) {
  if (typeof rootPath !== 'string' || !rootPath.trim()) {
    throw new Error(`Invalid path for ${label}`);
  }
  const filter = options && typeof options.filter === 'function' ? options.filter : null;
  const maxDepth =
    options && Number.isInteger(options.maxDepth) && options.maxDepth >= 0
      ? options.maxDepth
      : DEFAULT_MAX_TREE_DEPTH;
  const maxEntries =
    options && Number.isInteger(options.maxEntries) && options.maxEntries > 0
      ? options.maxEntries
      : DEFAULT_MAX_TREE_ENTRIES;
  const resolvedRoot = path.resolve(rootPath);

  let rootStat;
  try {
    rootStat = fs.lstatSync(resolvedRoot);
  } catch (err) {
    if (err && err.code === 'ENOENT') return;
    throw err;
  }
  if (rootStat.isSymbolicLink()) {
    throw new Error(`Refusing nested symlink in ${label}: ${resolvedRoot}`);
  }
  if (!rootStat.isDirectory()) return;

  const visitedDirs = new Set();
  if (typeof rootStat.dev === 'number' && typeof rootStat.ino === 'number') {
    visitedDirs.add(`${rootStat.dev}:${rootStat.ino}`);
  }

  const stack = [{ dir: resolvedRoot, depth: 0 }];
  let scannedEntries = 0;
  while (stack.length > 0) {
    const { dir: currentDir, depth } = stack.pop();
    const entries = fs.readdirSync(currentDir);
    for (const name of entries) {
      scannedEntries += 1;
      if (scannedEntries > maxEntries) {
        throw new Error(`Directory traversal cap (${maxEntries} entries) exceeded in ${label}: ${resolvedRoot}`);
      }
      const entryPath = path.join(currentDir, name);
      if (filter && !filter(entryPath)) continue;
      let st;
      try {
        st = fs.lstatSync(entryPath);
      } catch (err) {
        if (err && err.code === 'ENOENT') continue;
        throw err;
      }
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing nested symlink in ${label}: ${entryPath}`);
      }
      if (st.isDirectory()) {
        if (depth + 1 > maxDepth) {
          throw new Error(`Directory depth cap (${maxDepth}) exceeded in ${label}: ${entryPath}`);
        }
        if (typeof st.dev === 'number' && typeof st.ino === 'number') {
          const dirKey = `${st.dev}:${st.ino}`;
          if (visitedDirs.has(dirKey)) continue;
          visitedDirs.add(dirKey);
        }
        stack.push({ dir: entryPath, depth: depth + 1 });
      }
    }
  }
}

function readRegularBufferBounded(filePath, maxBytes = 1024 * 1024, label = 'file', stopDir = null) {
  if (typeof filePath !== 'string' || !filePath.trim()) {
    throw new Error(`Invalid path for ${label}`);
  }
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) {
    throw new Error(`Invalid maxBytes for ${label}: ${maxBytes}`);
  }
  const resolved = path.resolve(filePath);
  assertNoAncestorSymlinks(resolved, label, stopDir);

  const lst = fs.lstatSync(resolved);
  if (lst.isSymbolicLink()) {
    throw new Error(`Refusing symlink at ${label}: ${resolved}`);
  }
  if (!lst.isFile()) {
    throw new Error(`Expected regular file at ${label}: ${resolved}`);
  }
  if (lst.size > maxBytes) {
    throw new Error(`${label} exceeds ${maxBytes}-byte limit: ${resolved}`);
  }

  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(resolved, flags);
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      throw new Error(`Expected regular file at ${label}: ${resolved}`);
    }
    if (fst.size > maxBytes) {
      throw new Error(`${label} exceeds ${maxBytes}-byte limit: ${resolved}`);
    }

    const chunkSize = Math.min(65536, maxBytes + 1);
    const scratch = Buffer.allocUnsafe(chunkSize);
    const chunks = [];
    let total = 0;

    while (true) {
      const remainingPlusOne = maxBytes + 1 - total;
      const toRead = Math.min(chunkSize, remainingPlusOne);
      const bytesRead = fs.readSync(fd, scratch, 0, toRead, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new Error(`${label} exceeds ${maxBytes}-byte limit: ${resolved}`);
      }
      chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));
    }

    return Buffer.concat(chunks, total);
  } finally {
    fs.closeSync(fd);
  }
}

function readRegularFileBounded(filePath, maxBytes = 1024 * 1024, label = 'file', stopDir = null) {
  return readRegularBufferBounded(filePath, maxBytes, label, stopDir).toString('utf8');
}

function readRegularFileBoundedIfExists(filePath, maxBytes = 1024 * 1024, label = 'file', stopDir = null) {
  try {
    return readRegularFileBounded(filePath, maxBytes, label, stopDir);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function writeAllSync(fd, buf) {
  let offset = 0;
  while (offset < buf.length) {
    const written = fs.writeSync(fd, buf, offset, buf.length - offset);
    if (written <= 0) {
      throw new Error('Short write while writing file');
    }
    offset += written;
  }
}

function writeAtomicNoFollow(filePath, content, label = 'file', mode = 0o600, stopDir = null) {
  if (typeof filePath !== 'string' || !filePath.trim()) {
    throw new Error(`Invalid path for ${label}`);
  }
  const resolved = path.resolve(filePath);
  const dir = path.dirname(resolved);
  assertNoAncestorSymlinks(dir, `${label} parent dir`, stopDir);
  fs.mkdirSync(dir, { recursive: true });
  assertNoAncestorSymlinks(resolved, label, stopDir);
  assertNotSymlinkIfExists(resolved, label);

  const tmpPath = `${resolved}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW || 0);

  let fd = null;
  let createdTmp = false;
  try {
    fd = fs.openSync(tmpPath, flags, mode);
    createdTmp = true;
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
    writeAllSync(fd, buf);
    if (process.platform !== 'win32') {
      fs.fchmodSync(fd, mode);
    }
    fs.closeSync(fd);
    fd = null;

    assertNotSymlinkIfExists(resolved, label);
    fs.renameSync(tmpPath, resolved);
    createdTmp = false;
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        /* ignore close error */
      }
    }
    if (createdTmp) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        /* ignore cleanup error */
      }
    }
    throw err;
  }
}

function appendFileNoFollow(filePath, content, label = 'file', mode = 0o600, stopDir = null) {
  if (typeof filePath !== 'string' || !filePath.trim()) {
    throw new Error(`Invalid path for ${label}`);
  }
  const resolved = path.resolve(filePath);
  const dir = path.dirname(resolved);
  assertNoAncestorSymlinks(dir, `${label} parent dir`, stopDir);
  fs.mkdirSync(dir, { recursive: true });
  assertNoAncestorSymlinks(resolved, label, stopDir);
  assertNotSymlinkIfExists(resolved, label);

  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_APPEND |
    fs.constants.O_CREAT |
    (fs.constants.O_NOFOLLOW || 0);

  const fd = fs.openSync(resolved, flags, mode);
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      throw new Error(`Expected regular file at ${label}: ${resolved}`);
    }
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
    writeAllSync(fd, buf);
  } finally {
    fs.closeSync(fd);
  }
}

function parsePlainJsonObject(rawText, label = 'JSON') {
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`Invalid ${label}: ${err && err.message ? err.message : String(err)}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Expected plain JSON object for ${label}`);
  }
  return parsed;
}

const MAX_COPY_FILE_BYTES = 64 * 1024 * 1024;

function copyTreeSafe(srcPath, destPath, label = 'directory', stopDirOrOptions = null, options = {}) {
  if (typeof srcPath !== 'string' || !srcPath.trim()) {
    throw new Error(`Invalid source path for ${label}`);
  }
  if (typeof destPath !== 'string' || !destPath.trim()) {
    throw new Error(`Invalid destination path for ${label}`);
  }
  const opts =
    stopDirOrOptions && typeof stopDirOrOptions === 'object'
      ? stopDirOrOptions
      : options && typeof options === 'object'
        ? options
        : {};
  const stopDir =
    typeof stopDirOrOptions === 'string'
      ? stopDirOrOptions
      : typeof opts.stopDir === 'string'
        ? opts.stopDir
        : null;
  const srcStopDir =
    typeof opts.srcStopDir === 'string' && opts.srcStopDir.trim() ? opts.srcStopDir : null;
  const filter = typeof opts.filter === 'function' ? opts.filter : null;
  const resolvedSrc = path.resolve(srcPath);
  const resolvedDest = path.resolve(destPath);

  assertNoAncestorSymlinks(resolvedDest, label, stopDir);
  if (srcStopDir) {
    assertNoAncestorSymlinks(resolvedSrc, `${label} source`, srcStopDir);
  }
  assertNoSymlinksInTree(resolvedSrc, `${label} source`, { filter });
  assertNoSymlinksInTree(resolvedDest, `${label} destination`);

  const srcStat = fs.lstatSync(resolvedSrc);
  if (srcStat.isSymbolicLink()) {
    throw new Error(`Refusing symlink at ${label} source: ${resolvedSrc}`);
  }

  const destParent = path.dirname(resolvedDest);
  assertNoAncestorSymlinks(destParent, `${label} parent dir`, stopDir);
  fs.mkdirSync(destParent, { recursive: true });

  if (srcStat.isFile()) {
    const existingDest = assertNotSymlinkIfExists(resolvedDest, label);
    if (existingDest && existingDest.isDirectory()) {
      assertNoSymlinksInTree(resolvedDest, `${label} destination`);
      fs.rmSync(resolvedDest, { recursive: true, force: true });
    }
    const buf = readRegularBufferBounded(
      resolvedSrc,
      MAX_COPY_FILE_BYTES,
      `${label} source`,
      srcStopDir || resolvedSrc
    );
    const fileMode = srcStat.mode ? srcStat.mode & 0o777 : 0o644;
    writeAtomicNoFollow(resolvedDest, buf, label, fileMode || 0o644, stopDir);
    return;
  }

  if (!srcStat.isDirectory()) {
    throw new Error(`Unsupported entry type at ${label} source: ${resolvedSrc}`);
  }

  const stagePath = `${resolvedDest}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.stage`;
  let stageCreated = false;
  try {
    fs.mkdirSync(stagePath, { mode: 0o755 });
    stageCreated = true;

    const cpOpts = { recursive: true, force: true, dereference: false };
    if (filter) cpOpts.filter = filter;
    fs.cpSync(resolvedSrc, stagePath, cpOpts);

    assertNoAncestorSymlinks(resolvedDest, label, stopDir);
    assertNoSymlinksInTree(resolvedDest, `${label} destination`);

    const existingDest = assertNotSymlinkIfExists(resolvedDest, label);
    if (existingDest) {
      fs.rmSync(resolvedDest, { recursive: true, force: true });
    }
    fs.renameSync(stagePath, resolvedDest);
    stageCreated = false;
  } catch (err) {
    if (stageCreated) {
      try {
        fs.rmSync(stagePath, { recursive: true, force: true });
      } catch {
        /* ignore cleanup error */
      }
    }
    throw err;
  }
}

const PROTECTED_CREW_STORE_BASENAMES = new Set([
  '.crew.json',
  '.edgelord.json',
  '.rainmaker-inbox.jsonl',
  '.headhoncho.json',
  '.rainmaker.json',
  '.propellerhead.json',
  '.neckbeard.json',
  '.hipster.json',
  '.infrasmith.json',
  '.storyteller.json',
  '.cloutchaser.json',
  '.userchamp.json',
  '.redline.json',
  '.measureup.json',
  '.dealmaker.json',
  '.tinfoil.json',
  '.pacemaker.json',
]);

function assertNotProtectedOutputPath(targetPath, label = 'output path') {
  if (typeof targetPath !== 'string' || !targetPath.trim()) {
    throw new Error(`Invalid path for ${label}`);
  }
  const resolved = path.resolve(targetPath);
  const normPosix = resolved.split(path.sep).join('/');
  if (/(?:^|\/)(?:\.ai-audit|\.git)(?:\/|$)/i.test(normPosix)) {
    throw new Error(`Refusing protected destination at ${label}: .ai-audit and .git are read-only`);
  }
  const base = path.basename(resolved).toLowerCase();
  if (PROTECTED_CREW_STORE_BASENAMES.has(base) || base === '.env' || base.startsWith('.env.')) {
    throw new Error(`Refusing protected destination at ${label}: ${base} cannot be overwritten via --out`);
  }
}

module.exports = {
  DARWIN_SYSTEM_SYMLINKS,
  getHomeDir,
  resolveCrewConfigDir,
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  assertNotProtectedOutputPath,
  readRegularBufferBounded,
  readRegularFileBounded,
  readRegularFileBoundedIfExists,
  writeAtomicNoFollow,
  appendFileNoFollow,
  parsePlainJsonObject,
  copyTreeSafe,
};
