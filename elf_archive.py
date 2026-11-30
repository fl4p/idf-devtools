#!/usr/bin/env python3
"""Archive firmware ELFs at flash time so a later coredump can be symbolicated
against the exact build it crashed on.

``esp-coredump`` is SHA-gated: it only decodes a core against the ELF whose
``app_elf_sha256`` matches the flashed image. That sha lives in the ``.bin``'s
``esp_app_desc`` (the ``.elf`` has it zeroed) and is also embedded in every
coredump. So we:

  - dedup archived ELFs by that sha (one zstd-compressed copy per unique build),
  - log every flash as a (time, device, method, version, sha) index line, and
  - match a core back to its ELF by finding the sha in the dump, as 32 raw
    bytes or as the 64 lower-case hex characters the ELF-format core stores
    (``CONFIG_APP_RETRIEVE_LEN_ELF_SHA``). "Latest build flashed to <device>"
    is used only when asked for with --device/--at, and says so.

``app_elf_sha256`` is the SHA-256 of the ELF file itself, so ``extract`` hashes
what it decompresses and refuses a blob that is not the build it claims to be.
``archive`` copies the .bin and ELF out of the build dir together (``snapshot``) and
stores nothing unless the ELF hashes to the .bin's sha and the image is the version
the caller flashed; a pusher that holds the image for minutes snapshots it when it
picks it and passes ``snap=``. ``lookup``/``find``/``decode --device`` refuse an
index row whose sha holds another build (``row_problem``); ``verify`` lists them.

``store`` puts a build's ELF into the archive without an index row; a pusher calls it
when it picks the image, before anything is sent, so a push that dies before its row
is written still leaves a decodable build. Compression works on a private copy
(``blobs/<sha8>.elf.zst.src.tmp``) under an flock; that copy is deleted only once the
blob is in place and decompresses to it. A copy left by a failed or killed compression
is resumed by the next ``store``/``archive`` (and ``extract`` reads it directly).

Artifacts (``<build>/<project>.elf`` / ``.bin``) are read from
``<build>/project_description.json`` so this works in any ESP-IDF project; pass
``--elf``/``--bin`` to override. The archive lives at ``$ELF_ARCHIVE_DIR``, else the
first ``elf-archive/`` holding an index (ours, not group/world-writable) in the main
checkout behind a git worktree, then in the cwd or its parents up to the git repo
root, then likewise from this script (reaching the superproject when vendored),
else the main checkout's ``elf-archive/`` (a worktree never starts its own), else
``./elf-archive``.

Retention keeps the ``$ELF_ARCHIVE_KEEP`` (30) most recently flashed builds plus
the last ``$ELF_ARCHIVE_KEEP_PER_DEVICE`` (3) builds of every device, plus the
``$ELF_ARCHIVE_KEEP_UNINDEXED`` (20, ~9.7 MB each) newest stored builds that no index
row names, and every build with a pending ``.src.tmp`` copy.

Layout (under the archive dir):
  blobs/<sha8>.elf.zst   one zstd -19 ELF per unique build
  blobs/<sha8>.json      build meta {version, date, time, idf, sha}
  index.jsonl            one line per flash event
  pruned.jsonl           one line per pruned build (verify tells pruned from lost)
  .lock                  flock: storing a build + its row and pruning never interleave

CLI:
  elf_archive.py archive <device> [--method ota|serial] [--build-dir DIR]
                                   [--elf P] [--bin P] [--at ISO] [--foreground]
  elf_archive.py store  [--build-dir DIR] [--elf P] [--bin P] [--foreground]  # no index row
  elf_archive.py list   [--device D]                         # '!' = row of another build
  elf_archive.py verify [--device D] [--deep]
      # exit 1 on rows of another build, rows whose kept ELF is gone (LOST),
      # and .src.tmp copies no run is compressing (ORPHAN)
  elf_archive.py find    --device D [--at ISO] | --sha SHA   # extract ELF to a tmp path
  elf_archive.py decode [--sha S | --device D [--at ISO]] [--search DIR] <core.bin>
      # match + esp-coredump; without an archived match, searches the build dirs of the
      # repo's git worktrees (and --search) for the ELF whose sha256 is in the core
"""
import argparse
import contextlib
import datetime
import fcntl
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time



def _repo_dirs(start):
    """`start` and its parents up to the enclosing git repo root (past submodule
    roots to the superproject). Outside a repo: just `start`."""
    out, p = [], os.path.abspath(start)
    while True:
        out.append(p)
        g = os.path.join(p, '.git')
        if os.path.isdir(g):
            return out
        if os.path.isfile(g):
            try:
                if '/modules/' not in open(g).read():
                    return out
            except OSError:
                return out
        up = os.path.dirname(p)
        if up == p:
            return out[:1]
        p = up


def _trusted(path):
    st = os.stat(path)
    return st.st_uid == os.getuid() and not st.st_mode & 0o022


def _main_checkout(start):
    """Main working tree behind the git worktree holding `start`, else None."""
    for p in _repo_dirs(start):
        g = os.path.join(p, '.git')
        if not os.path.isfile(g):
            continue
        try:
            line = open(g).read().strip()
        except OSError:
            return None
        if line.startswith('gitdir:') and '/worktrees/' in line:
            gd = os.path.normpath(os.path.join(p, line[7:].strip()))
            common = gd[:gd.rindex('/worktrees/')]
            if common.endswith('/.git'):
                return os.path.dirname(common)
            if '/.git/modules/' in common:
                return common.replace('/.git/modules/', '/', 1)
    return None


def _find_archive_dir(starts=None):
    """First `elf-archive/` holding an index (owned by us, not group/world-writable)
    in the main checkout behind a git worktree, then in the repo of the cwd or of
    this script; else the main checkout's, else ./elf-archive. A worktree never
    starts an archive of its own."""
    starts = starts or [os.getcwd(), os.path.dirname(os.path.abspath(__file__))]
    mains = [m for m in (_main_checkout(st) for st in starts) if m]
    for base in [d for st in mains + starts for d in _repo_dirs(st)]:
        d = os.path.join(base, 'elf-archive')
        idx = os.path.join(d, 'index.jsonl')
        if os.path.exists(idx) and _trusted(d) and _trusted(idx):
            return d
    for m in mains:  # only a main checkout that exists and is ours, with no untrusted archive
        d = os.path.join(m, 'elf-archive')
        if os.path.isdir(m) and _trusted(m) and (not os.path.exists(d) or _trusted(d)):
            return d
    return os.path.join(os.getcwd(), 'elf-archive')


ARCHIVE_DIR = os.environ.get('ELF_ARCHIVE_DIR') or _find_archive_dir()
BLOBS_DIR = os.path.join(ARCHIVE_DIR, 'blobs')
INDEX = os.path.join(ARCHIVE_DIR, 'index.jsonl')
PRUNED = os.path.join(ARCHIVE_DIR, 'pruned.jsonl')
APP_DESC_MAGIC = 0xABCD5432
ZSTD_LEVEL = '19'
KEEP_BUILDS = int(os.environ.get('ELF_ARCHIVE_KEEP', '30'))  # prune all but the N newest builds
KEEP_PER_DEVICE = int(os.environ.get('ELF_ARCHIVE_KEEP_PER_DEVICE', '3'))  # ...and each device's last N
KEEP_UNINDEXED = int(os.environ.get('ELF_ARCHIVE_KEEP_UNINDEXED', '20'))  # ...and the newest N without a row
LOCK_WAIT_S = 120  # wait this long for another run compressing the same build


def default_artifacts(build_dir='build'):
    """Return (elf, bin) for the project in `build_dir`, read from
    project_description.json; fall back to the newest *.elf there. (None, None)
    if nothing is found."""
    desc = os.path.join(build_dir, 'project_description.json')
    if os.path.exists(desc):
        try:
            d = json.load(open(desc))
            elf = os.path.join(build_dir, d['app_elf'])
            bin = os.path.join(build_dir, d.get('app_bin', d['app_elf'][:-4] + '.bin'))
            return elf, bin
        except Exception:
            pass
    elfs = sorted(glob.glob(os.path.join(build_dir, '*.elf')), key=os.path.getmtime, reverse=True)
    if elfs:
        return elfs[0], elfs[0][:-4] + '.bin'
    return None, None


def read_app_desc(path):
    """Parse esp_app_desc_t {version, project, time, date, idf, sha} from a
    firmware image. The .bin holds the real app_elf_sha256; the .elf zeroes it,
    so pass the .bin for a usable sha. Returns None if the magic isn't found."""
    with open(path, 'rb') as f:
        data = f.read(0x4000)  # app_desc sits at the image head; cap the scan
    off = data.find(struct.pack('<I', APP_DESC_MAGIC))
    if off < 0:
        return None

    def s(rel, n):
        return data[off + rel:off + rel + n].split(b'\x00', 1)[0].decode('utf-8', 'replace')

    return dict(version=s(0x10, 32), project=s(0x30, 32), time=s(0x50, 16),
                date=s(0x60, 16), idf=s(0x70, 32),
                sha=data[off + 0x90:off + 0x90 + 32].hex())


def _now_iso():
    return datetime.datetime.now().astimezone().isoformat(timespec='seconds')


def _prune_log_init():
    if not os.path.exists(PRUNED):
        os.makedirs(ARCHIVE_DIR, exist_ok=True)
        with open(PRUNED, 'a') as f:
            f.write(json.dumps(dict(start=_now_iso())) + '\n')


def _pruned():
    """(start of the prune log, {sha8: time it was last pruned}); None, {} without a log."""
    if not os.path.exists(PRUNED):
        return None, {}
    start, out = None, {}
    with open(PRUNED) as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                start = start or r.get('start')
                if 'sha8' in r:
                    out[r['sha8']] = max(out.get(r['sha8'], _dt(r['ts'])), _dt(r['ts']))
    return _dt(start), out


_alock = [0, None]


@contextlib.contextmanager
def _archive_lock():
    """Archive-wide flock (re-entrant in-process): storing a build plus its index row and
    pruning never interleave, so a prune cannot drop a build a run just reported stored."""
    if not _alock[0]:
        os.makedirs(ARCHIVE_DIR, exist_ok=True)
        fd = os.open(os.path.join(ARCHIVE_DIR, '.lock'), os.O_CREAT | os.O_RDWR, 0o644)
        fcntl.flock(fd, fcntl.LOCK_EX)
        _alock[1] = fd
    _alock[0] += 1
    try:
        yield
    finally:
        _alock[0] -= 1
        if not _alock[0]:
            os.close(_alock[1])


def _dt(ts):
    d = datetime.datetime.fromisoformat(ts)
    return d if d.tzinfo else d.astimezone()


def _read_index():
    if not os.path.exists(INDEX):
        return []
    out = []
    with open(INDEX) as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def _file_sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def _compress(elf, tmp, blob, rm_src=False):
    """zstd-compress `elf` to `tmp`, check it decompresses to `elf`, then rename it to
    `blob` atomically. Used inline (foreground) and as a detached worker. `rm_src`
    deletes `elf` only once `blob` is in place; on any failure it stays to be resumed."""
    want = _file_sha(elf)
    try:
        subprocess.run(['zstd', f'-{ZSTD_LEVEL}', '-q', '-f', elf, '-o', tmp], check=True)
        out = subprocess.run(['zstd', '-dc', tmp], capture_output=True, check=True).stdout
        if hashlib.sha256(out).hexdigest() != want:
            raise ShaMismatch(f'{tmp} does not decompress to {elf}')
        os.replace(tmp, blob)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    if rm_src:
        os.unlink(elf)


class ShaMismatch(Exception):
    pass


def _copy_hash(src, dst):
    """Copy `src` to `dst` (a path or a writable fd), returning the sha256 of the bytes written."""
    h = hashlib.sha256()
    with open(src, 'rb') as fi, open(dst, 'wb', closefd=not isinstance(dst, int)) as fo:
        for chunk in iter(lambda: fi.read(1 << 20), b''):
            h.update(chunk)
            fo.write(chunk)
    return h.hexdigest()


class Snapshot:
    """Private copies of an image (.bin) and its ELF, taken together and checked to
    belong to each other. `bin`/`elf` are the copies, `desc` the .bin's app_desc,
    `bin_sha256` the sha256 of the .bin, `verified` False when the .bin carries no
    app_elf_sha256 (then desc['sha'] is the ELF's own hash). close() deletes them."""

    def __init__(self, d, bin, elf, desc, bin_sha256, verified, src_bin, src_elf):
        self.dir, self.bin, self.elf, self.desc = d, bin, elf, desc
        self.bin_sha256, self.verified, self.src_bin, self.src_elf = bin_sha256, verified, src_bin, src_elf

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def snapshot(bin=None, elf=None, build_dir=None):
    """Copy the image and its ELF out of the build dir (default: the .bin's dir, else
    ./build) now, so a later rebuild there cannot swap them. Raises ShaMismatch when
    the ELF does not hash to the .bin's app_elf_sha256 (the build dir was rebuilt in
    between or is mid-build), and FileNotFoundError when a file is missing."""
    if build_dir is None:
        build_dir = os.path.dirname(os.path.abspath(bin)) if bin else 'build'
    if elf is None or bin is None:
        de, db = default_artifacts(build_dir)
        elf, bin = elf or de, bin or db
    if not elf or not os.path.exists(elf):
        raise FileNotFoundError(f'no ELF to archive (build-dir {build_dir!r})')
    if not bin or not os.path.exists(bin):
        raise FileNotFoundError(f'no image next to {elf}')
    d = tempfile.mkdtemp(prefix='elf-snap-')
    try:
        sbin = os.path.join(d, os.path.basename(bin))
        selfp = os.path.join(d, os.path.basename(elf))
        bin_sha = _copy_hash(bin, sbin)
        elf_sha = _copy_hash(elf, selfp)
        desc = read_app_desc(sbin)
        if not desc:
            raise ShaMismatch(f'{bin}: no app descriptor')
        verified = set(bytes.fromhex(desc['sha'])) != {0}
        if not verified:
            desc['sha'] = elf_sha
        elif desc['sha'] != elf_sha:
            raise ShaMismatch(f'{elf} (sha256 {elf_sha[:8]}) is not the ELF of {bin} '
                              f'(app_elf_sha256 {desc["sha"][:8]}, {desc["version"]}): '
                              f'the build dir changed between the two files')
        return Snapshot(d, sbin, selfp, desc, bin_sha, verified, bin, elf)
    except BaseException:
        shutil.rmtree(d, ignore_errors=True)
        raise


def archive(device, method='ota', elf=None, bin=None, when=None, version=None,
            build_dir='build', background=True, snap=None):
    """Compress+store build ELF (dedup by app_elf_sha256) and append a flash event.
    `snap` is a Snapshot taken when the image was chosen (pass it when the build dir
    may be rebuilt before this runs); without one, a snapshot is taken now. The ELF
    is stored only when it hashes to the image's app_elf_sha256 and `version` (if
    given) is the image's own; otherwise nothing is stored or logged. When storing
    fails the flash is still logged (verify then reports it LOST). Compression
    (~9 s) runs detached on a private copy, so it never blocks the flash flow and
    a rebuild cannot change it; the blob appears atomically when done. Prunes to
    KEEP_BUILDS afterwards. Returns the index entry dict, None when not stored."""
    own = snap is None
    try:
        if own:
            snap = snapshot(bin, elf, build_dir)
    except (FileNotFoundError, ShaMismatch) as e:
        print(f'elf-archive: ERROR {e}; not archived', file=sys.stderr)
        return None
    try:
        return _archive_snap(device, method, snap, when, version, background)
    except (ShaMismatch, OSError, subprocess.CalledProcessError) as e:
        print(f'elf-archive: ERROR {e}; not archived', file=sys.stderr)
        return None
    finally:
        if own:
            snap.close()


def _paths(sha8):
    blob = os.path.join(BLOBS_DIR, f'{sha8}.elf.zst')
    return blob, blob + '.tmp', blob + '.src.tmp'


def _lock(path, wait=0.0):
    """fd of `path` (created if missing) holding its exclusive flock, else None after
    `wait` s. The lock dies with its holder, so a killed run never blocks the next."""
    end = time.time() + wait
    while True:
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if os.path.samestat(os.fstat(fd), os.stat(path)):
                return fd
        except (BlockingIOError, FileNotFoundError):
            pass
        os.close(fd)
        if time.time() >= end:
            return None
        time.sleep(0.2)


def _held(path):
    """True while a live run holds `path`'s flock."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except FileNotFoundError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def _run(fd, src, tmp, blob, background):
    """Compress the locked copy `src`; a detached worker inherits `fd` and with it the lock."""
    sha8 = os.path.basename(blob)[:8]
    if background:
        # own session so it outlives the flash; argv only, no shell
        subprocess.Popen([sys.executable, os.path.abspath(__file__), '_compress', src, tmp, blob,
                          '--rm-src'], pass_fds=(fd,), start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(f'archiving build {sha8} -> {os.path.relpath(blob)} (compressing in background)')
    else:
        _compress(src, tmp, blob, rm_src=True)
        print(f'archived build {sha8} ({os.path.getsize(blob) / 1e6:.1f} MB) -> {os.path.relpath(blob)}')


def _store(snap, background):
    """Put snap's ELF into blobs/ (dedup by sha, no index row). Raises on failure."""
    desc = snap.desc
    sha, sha8 = desc['sha'], desc['sha'][:8]
    os.makedirs(BLOBS_DIR, exist_ok=True)
    _prune_log_init()
    blob, tmp, src = _paths(sha8)
    if os.path.exists(blob):
        os.utime(blob)  # recency for KEEP_UNINDEXED
        print(f'build {sha8} already archived')
        return
    fd = _lock(src, LOCK_WAIT_S)
    if fd is None:
        raise OSError(f'build {sha8}: {src} stayed locked by another run for {LOCK_WAIT_S} s')
    try:
        if os.path.exists(blob):
            os.unlink(src)
            print(f'build {sha8} already archived')
            return
        meta = os.path.join(BLOBS_DIR, f'{sha8}.json')
        with open(meta, 'w') as f:
            json.dump(desc, f, indent=2)
        if _file_sha(src) != sha:  # else a whole copy left by an interrupted run
            os.ftruncate(fd, 0)
            if _copy_hash(snap.elf, fd) != sha:
                os.unlink(src)
                os.unlink(meta)
                raise ShaMismatch(f'snapshot {snap.elf} changed')
        _run(fd, src, tmp, blob, background)
    finally:
        os.close(fd)


def resume(background=True):
    """Compress every `.src.tmp` copy no live run holds (left by a failed or killed
    compression) that hashes to its recorded sha; drop empty ones and ones whose blob
    exists. Others are kept and reported. Returns the sha8s not resumed."""
    left = []
    names = sorted(os.listdir(BLOBS_DIR)) if os.path.isdir(BLOBS_DIR) else []
    for name in names:
        if not name.endswith('.elf.zst.src.tmp'):
            continue
        blob, tmp, src = _paths(name[:-len('.elf.zst.src.tmp')])
        fd = _lock(src)
        if fd is None:
            continue  # a live run compresses it
        try:
            meta = blob_meta(name[:8]) or {}
            if os.path.exists(blob) or not os.fstat(fd).st_size:
                for p in (src, tmp):
                    if os.path.exists(p):
                        os.unlink(p)
            elif _file_sha(src) == meta.get('sha'):
                print(f'resuming build {name[:8]} left by an interrupted run')
                _run(fd, src, tmp, blob, background)
            else:
                left.append(name[:8])
                print(f'elf-archive: WARN {src} does not hash to its build meta; kept', file=sys.stderr)
        except (OSError, ShaMismatch, subprocess.CalledProcessError) as e:
            left.append(name[:8])
            print(f'elf-archive: ERROR resuming {name[:8]}: {e}; {src} kept', file=sys.stderr)
        finally:
            os.close(fd)
    return left


def store(snap=None, bin=None, elf=None, build_dir=None, background=True):
    """Put an image's ELF into the archive without an index row, so a core of that image
    decodes even if its flash is never logged (pusher killed mid-push, image flashed by
    hand). Call it when the image is picked, before it is sent. Returns the build's sha
    once the blob exists or its compression runs; else prints an ERROR, returns None."""
    own = snap is None
    try:
        if own:
            snap = snapshot(bin, elf, build_dir)
        with _archive_lock():
            _store(snap, background)
    except (OSError, ShaMismatch, subprocess.CalledProcessError) as e:
        print(f'elf-archive: ERROR {e}; not stored', file=sys.stderr)
        return None
    finally:
        if own and snap:
            snap.close()
    _tidy(background)
    return snap.desc['sha']


def _tidy(background):
    try:
        resume(background)
        prune()
    except Exception as e:  # the build is stored; housekeeping only warns
        print(f'elf-archive: WARN resume/prune failed: {e}', file=sys.stderr)


def _archive_snap(device, method, snap, when, version, background):
    desc = snap.desc
    if version and desc.get('version') and version != desc['version']:
        print(f'elf-archive: ERROR {device} was given {version}, but {snap.src_bin} is now '
              f'{desc["version"]} (sha {desc["sha"][:8]}): the image changed since the flash; '
              f'not archived', file=sys.stderr)
        return None
    if not snap.verified:
        print(f'WARN: no app_elf_sha256 in {snap.src_bin}; keyed by ELF content hash '
              f'({desc["sha"][:8]}) — coredump auto-match unavailable for this build', file=sys.stderr)
    entry = dict(ts=when or _now_iso(), device=device, method=method,
                 version=version or desc.get('version'), sha=desc['sha'],
                 built=f"{desc.get('date', '')} {desc.get('time', '')}".strip(),
                 idf=desc.get('idf'))
    with _archive_lock():
        try:
            _store(snap, background)
            ok = True
        except (OSError, ShaMismatch, subprocess.CalledProcessError) as e:
            ok = False  # the flash happened: still log it, so verify reports the ELF as LOST
            print(f'elf-archive: ERROR {e}; flash logged, ELF not stored', file=sys.stderr)
        with open(INDEX, 'a') as f:
            f.write(json.dumps(entry) + '\n')
    print(f'logged: {entry["ts"]}  {device:<14} {method:<6} {entry["version"]}')
    _tidy(background)
    return entry if ok else None


def _kept_indexed(rows, keep, per_device):
    """(sha8s retention keeps for their index rows, every sha8 some row names)."""
    last_ts = {}
    by_dev = {}
    for r in sorted(rows, key=lambda r: r['ts'], reverse=True):
        s = r['sha'][:8]
        last_ts.setdefault(s, r['ts'])
        if r.get('method', '').endswith('-failed'):
            continue  # not running on the device: no per-device slot
        d = by_dev.setdefault(r['device'], [])
        if s not in d:
            d.append(s)
    keep_set = {s for s, _ in sorted(last_ts.items(), key=lambda kv: kv[1],
                                     reverse=True)[:keep]}
    for d in by_dev.values():
        keep_set.update(d[:per_device])
    return keep_set, set(last_ts)


def _unindexed(indexed):
    """{sha8: newest mtime} of the stored builds no index row names."""
    out = {}
    for name in os.listdir(BLOBS_DIR) if os.path.isdir(BLOBS_DIR) else []:
        s = name.split('.', 1)[0]
        if s not in indexed:
            try:
                out[s] = max(out.get(s, 0), os.path.getmtime(os.path.join(BLOBS_DIR, name)))
            except FileNotFoundError:
                pass
    return out


def prune(keep=KEEP_BUILDS, per_device=KEEP_PER_DEVICE, unindexed=KEEP_UNINDEXED):
    """Delete builds (blob + meta) that are neither among the `keep`
    most-recently-flashed, nor among the last `per_device` builds of any device, nor
    among the `unindexed` newest stored builds without an index row (by file mtime),
    nor pending compression (.src.tmp). Recency is the latest index ts referencing
    each sha. The index itself is kept intact as flash history; aged-out entries
    just lose their ELF."""
    if not os.path.isdir(BLOBS_DIR):
        return
    with _archive_lock():
        keep_set, indexed = _kept_indexed(_read_index(), keep, per_device)
        un = _unindexed(indexed)
        keep_set.update(sorted(un, key=un.get, reverse=True)[:unindexed])
        names = os.listdir(BLOBS_DIR)
        keep_set.update(n.split('.', 1)[0] for n in names if n.endswith('.src.tmp'))
        _prune_log_init()
        for name in names:
            sha8 = name.split('.', 1)[0]
            if name.endswith('.tmp') or sha8 in keep_set:
                continue
            if name.endswith('.elf.zst'):
                with open(PRUNED, 'a') as f:  # before the delete: verify tells pruned from lost
                    f.write(json.dumps(dict(ts=_now_iso(), sha8=sha8)) + '\n')
            with contextlib.suppress(FileNotFoundError):
                os.remove(os.path.join(BLOBS_DIR, name))
            if name.endswith('.elf.zst'):
                print(f'pruned build {sha8} (retention cap {keep})')


def _meta_sha(sha):
    """Full sha recorded for the blob that `sha` (a hex prefix of >= 8 chars)
    would select, or None. Blobs are keyed by sha[:8] only, so the caller's
    whole prefix must agree with the recorded sha, not just its first 8."""
    sha = (sha or '').lower()
    if len(sha) < 8:
        return None
    p = os.path.join(BLOBS_DIR, f'{sha[:8]}.json')
    if not os.path.exists(p):
        return None
    full = json.load(open(p)).get('sha', '').lower()
    return full if full.startswith(sha) else None


def _blob_for_sha(sha):
    p = os.path.join(BLOBS_DIR, f'{sha[:8].lower()}.elf.zst')
    return p if os.path.exists(p) else None


def blob_meta(sha):
    """Recorded build meta {version, date, time, idf, sha} of the blob `sha` selects, else None."""
    p = os.path.join(BLOBS_DIR, f'{(sha or "")[:8].lower()}.json')
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def row_problem(row):
    """Why the index row `row` does not point at its own build's ELF, else None:
    the archived blob under its sha is another build (other sha, or a version other
    than the one the row records). A row without a blob (pruned) is not a problem."""
    meta = blob_meta(row.get('sha'))
    if meta is None:
        return None
    if meta.get('sha', '').lower() != (row.get('sha') or '').lower():
        return f"blob {row['sha'][:8]} is build {meta.get('sha', '')[:16]}, not {row['sha'][:16]}"
    if row.get('version') and meta.get('version') and row['version'] != meta['version']:
        return (f"{row['device']} {row['ts']} records {row['version']}, but the ELF archived "
                f"under {row['sha'][:8]} is {meta['version']} (built {meta.get('date', '')} "
                f"{meta.get('time', '')}): the image changed in the build dir before archiving")
    return None


def _lookup_row(device=None, at=None):
    rows = [r for r in _read_index() if not r.get('method', '').endswith('-failed')]
    if device:
        rows = [r for r in rows if r['device'] == device]
    if at:
        rows = [r for r in rows if r['ts'] <= at]
    rows.sort(key=lambda r: r['ts'])
    return rows[-1] if rows else None


def lookup(device=None, at=None, sha=None):
    """Resolve a flash event -> its blob sha. If `sha` given, use it directly.
    Else pick the latest entry for `device` with ts <= `at` (or the latest); raises
    ShaMismatch when that entry's sha holds another build's ELF (row_problem)."""
    if sha:
        full = _meta_sha(sha)
        return full if full and _blob_for_sha(full) else None
    row = _lookup_row(device, at)
    if row and (why := row_problem(row)):
        raise ShaMismatch(why)
    return row['sha'] if row else None


def core_sha_hex(data):
    """app_elf_sha256 prefix (hex) from an ELF-format core's ESP_CORE_DUMP_INFO
    note (stored as ASCII hex after a 4-byte version), else None."""
    m = re.search(rb'ESP_CORE_DUMP_INFO\x00+.{4}([0-9a-f]{8,64})', data, re.S)
    return m.group(1).decode() if m else None


def sha_from_core(core_path):
    """Return the archived build sha that appears in the coredump, else None.
    The dump embeds app_elf_sha256: the ELF-format core as 64 hex characters
    (CONFIG_APP_RETRIEVE_LEN_ELF_SHA=64), other formats as the 32 raw bytes.
    Both are searched."""
    data = open(core_path, 'rb').read()
    for name in sorted(os.listdir(BLOBS_DIR)) if os.path.isdir(BLOBS_DIR) else []:
        if not name.endswith('.json'):
            continue
        sha = json.load(open(os.path.join(BLOBS_DIR, name)))['sha'].lower()
        blob = os.path.join(BLOBS_DIR, name[:-5] + '.elf.zst')
        if not any(os.path.exists(blob + x) for x in ('', '.tmp', '.src.tmp')):
            continue  # meta left by a failed compression
        raw = bytes.fromhex(sha)
        if set(raw) == {0}:
            continue
        if raw in data or sha.encode() in data or sha.upper().encode() in data:
            return sha
    return None


def _search_dirs(extra=()):
    """Build dirs of the cwd's repo and its git worktrees, plus `extra`."""
    out = list(extra)
    try:
        wt = subprocess.run(['git', 'worktree', 'list', '--porcelain'], capture_output=True,
                            text=True, timeout=10).stdout
        roots = [l[9:] for l in wt.splitlines() if l.startswith('worktree ')]
    except (OSError, subprocess.TimeoutExpired):
        roots = []
    for r in roots or [_repo_dirs(os.getcwd())[-1]]:
        out += [os.path.join(r, 'build')] + glob.glob(os.path.join(r, 'build', '*'))
    return [d for d in out if os.path.isdir(d)]


def local_elf_for_core(core_path, extra=()):
    """ELF in a local build dir whose sha256 appears in the core, else None."""
    data = open(core_path, 'rb').read()
    for d in _search_dirs(extra):
        for elf in glob.glob(os.path.join(d, '*.elf')):
            h = hashlib.sha256()
            with open(elf, 'rb') as f:
                for chunk in iter(lambda: f.read(1 << 20), b''):
                    h.update(chunk)
            hx = h.hexdigest().encode()
            if h.digest() in data or hx in data or hx.upper() in data:
                return elf
    return None


def extract(sha, dest=None, verify=True):
    """Decompress an archived ELF to `dest` (or a tmp file). Returns the path.
    `sha` may be a prefix (>= 8 hex chars); all of it must match the recorded
    sha. With `verify`, the decompressed ELF must hash to the recorded sha
    (app_elf_sha256 is sha256 of the ELF file), else ShaMismatch. A build still
    (or no longer) compressing is copied from its whole `.src.tmp` copy."""
    full = _meta_sha(sha)
    if full is None and os.path.exists(os.path.join(BLOBS_DIR, f'{sha[:8].lower()}.json')):
        raise ShaMismatch(f'archived build {sha[:8]} is not {sha}')
    blob = _blob_for_sha(sha)
    src = _paths(sha[:8].lower())[2]
    whole_src = not blob and full and os.path.exists(src) and _file_sha(src) == full
    if not blob and not whole_src:
        if any(os.path.exists(os.path.join(BLOBS_DIR, f'{sha[:8]}.elf.zst{x}'))
               for x in ('.tmp', '.src.tmp')):
            raise FileNotFoundError(f'build {sha[:8]} is still compressing — retry shortly')
        raise FileNotFoundError(f'no archived ELF for sha {sha[:8]}')
    if dest is None:
        fd, dest = tempfile.mkstemp(prefix=f'idf-{sha[:8]}-', suffix='.elf')
        os.close(fd)
    if whole_src:
        blob = src
        shutil.copyfile(src, dest)
    else:
        with open(dest, 'wb') as out:
            subprocess.run(['zstd', '-dc', blob], stdout=out, check=True)
    if verify and full:
        h = hashlib.sha256(open(dest, 'rb').read()).hexdigest()
        if h != full:
            os.unlink(dest)
            raise ShaMismatch(f'archived ELF {blob} hashes to {h[:16]}, '
                              f'not the recorded {full[:16]}')
    return dest


def unindexed_builds():
    """[(sha8, mtime, meta or {})] of stored builds no index row names, newest first."""
    un = _unindexed(_kept_indexed(_read_index(), 0, 0)[1])
    return [(s, t, blob_meta(s) or {}) for s, t in sorted(un.items(), key=lambda kv: -kv[1])]


def verify(device=None, deep=False):
    """Print every index row whose sha holds another build's ELF, every build retention
    keeps for its rows whose ELF is gone (LOST, not pruned), every `.src.tmp` copy no
    live run is compressing (ORPHAN) and, with `deep`, every blob that does not hash to
    its sha. Stored builds without a row are listed for information. Returns 1 if any
    problem, else 0."""
    bad, seen = 0, set()
    rows = _read_index()
    for r in rows:
        if device and r['device'] != device:
            continue
        if why := row_problem(r):
            bad += 1
            print(f"MISMATCH {r['ts']} {r['device']} {r['method']} {r['sha'][:8]}: {why}")
        if deep and r['sha'] not in seen and _blob_for_sha(r['sha']):
            seen.add(r['sha'])
            try:
                os.unlink(extract(r['sha']))
            except Exception as e:
                bad += 1
                print(f"BAD BLOB {r['sha'][:8]}: {e}")
    kept, _ = _kept_indexed(rows, KEEP_BUILDS, KEEP_PER_DEVICE)
    start, pruned = _pruned()
    old = 0
    for s in sorted(kept):
        rs = [r for r in rows if r['sha'][:8] == s and (not device or r['device'] == device)]
        if not rs or any(os.path.exists(p) for p in (_paths(s)[0], _paths(s)[2])):
            continue
        last = max(_dt(r['ts']) for r in rs)
        if s in pruned and pruned[s] >= last:
            continue  # pruned after its last flash, by a narrower retention
        if not start or last < start:
            old += 1  # may have been pruned by a rule older than the prune log
            continue
        bad += 1
        print(f"LOST {s}: no ELF and not pruned since its last flash, though retention keeps it for "
              + ', '.join(f"{r['device']} {r['ts']} {r.get('version', '')}" for r in rs[-3:]))
    if old:
        print(f'UNVERIFIED {old} build(s) retention keeps have no ELF but predate the prune log '
              f'({start or "none yet"}): pruned or lost, cannot tell')
    for name in sorted(os.listdir(BLOBS_DIR)) if os.path.isdir(BLOBS_DIR) else []:
        if name.endswith('.src.tmp'):
            p = os.path.join(BLOBS_DIR, name)
            if _held(p):
                print(f'COMPRESSING {name[:8]}')
            elif os.path.exists(p):
                bad += 1
                print(f'ORPHAN {p}: a copy no run is compressing (the next store/archive resumes it)')
    for s, t, meta in unindexed_builds():
        print(f"UNINDEXED {s} {meta.get('version', '?')}: stored "
              f"{datetime.datetime.fromtimestamp(t).isoformat(timespec='seconds')}, no flash row")
    print(f'{bad} problem(s)' if bad else 'all flash events point at their own build')
    return 1 if bad else 0


def main():
    if len(sys.argv) >= 5 and sys.argv[1] == '_compress':
        # detached worker spawned by archive(): _compress <elf> <tmp> <blob> [--rm-src]
        _compress(sys.argv[2], sys.argv[3], sys.argv[4], '--rm-src' in sys.argv[5:])
        return 0

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)

    a = sub.add_parser('archive', help='store build ELF + log a flash event')
    a.add_argument('device')
    a.add_argument('--method', default='serial', choices=['ota', 'serial'])
    a.add_argument('--at', help='ISO timestamp of the flash (default now)')
    a.add_argument('--build-dir', default='build')
    a.add_argument('--elf', help='override ELF path (default from project_description.json)')
    a.add_argument('--bin', help='override .bin path (for the app_elf_sha256)')
    a.add_argument('--version', help='override version (default from .bin app_desc)')
    a.add_argument('--foreground', action='store_true',
                   help='compress synchronously instead of detaching')

    s = sub.add_parser('store', help='store a build ELF without logging a flash (exit 1 if not stored)')
    s.add_argument('--build-dir')
    s.add_argument('--elf')
    s.add_argument('--bin')
    s.add_argument('--foreground', action='store_true', help='compress synchronously')

    l = sub.add_parser('list', help='show flash history ("!" marks a row whose ELF is another build)')
    l.add_argument('--device')

    v = sub.add_parser('verify', help='check every flash event points at its own build\'s ELF')
    v.add_argument('--device')
    v.add_argument('--deep', action='store_true',
                   help='also decompress each blob and check it hashes to its sha')

    f = sub.add_parser('find', help='extract the ELF for a device/time or sha')
    f.add_argument('--device')
    f.add_argument('--at')
    f.add_argument('--sha')
    f.add_argument('-o', '--out', help='write ELF here (default a tmp file)')

    d = sub.add_parser('decode', help='auto-match a coredump to its ELF + symbolicate')
    d.add_argument('core', help='decoded coredump .bin')
    d.add_argument('--device')
    d.add_argument('--at')
    d.add_argument('--sha')
    d.add_argument('--core-format', default='raw')
    d.add_argument('--search', action='append', default=[], metavar='DIR',
                   help='extra build dir to search when the archive has no match')

    args = ap.parse_args()

    if args.cmd == 'archive':
        return 0 if archive(args.device, args.method, args.elf, args.bin, args.at, args.version,
                            build_dir=args.build_dir, background=not args.foreground) else 1

    if args.cmd == 'store':
        sha = store(bin=args.bin, elf=args.elf, build_dir=args.build_dir,
                    background=not args.foreground)
        if sha and args.foreground and not _blob_for_sha(sha):  # must exist by now
            print(f'elf-archive: ERROR build {sha[:8]} not in {BLOBS_DIR}', file=sys.stderr)
            sha = None
        return 0 if sha else 1

    if args.cmd == 'list':
        rows = _read_index()
        if args.device:
            rows = [r for r in rows if r['device'] == args.device]
        for r in rows:
            print(f"{r['ts']}  {r['device']:<14} {r['method']:<6} {r['sha'][:8]}"
                  f"{'!' if row_problem(r) else ' '} {r.get('version', '')}")
        if not rows:
            print('(no flash events recorded)')
        for sha8, t, meta in [] if args.device else unindexed_builds():
            print(f"{datetime.datetime.fromtimestamp(t).isoformat(timespec='seconds')}  "
                  f"{'(stored)':<14} {'-':<6} {sha8}? {meta.get('version', '')}")
        return 0

    if args.cmd == 'verify':
        return verify(args.device, args.deep)

    if args.cmd == 'find':
        try:
            sha = lookup(args.device, args.at, args.sha)
            if not sha:
                print('no matching archived ELF', file=sys.stderr)
                return 1
            print(extract(sha, args.out))
        except ShaMismatch as e:
            print(e, file=sys.stderr)
            return 1
        for r in _read_index():
            if r['sha'] == sha and (why := row_problem(r)):
                print(f'WARNING: {why}', file=sys.stderr)
        return 0

    if args.cmd == 'decode':
        in_core = sha_from_core(args.core)
        if args.sha:
            sha, how = lookup(sha=args.sha), 'sha'
            if sha and in_core and in_core != sha:
                print(f'--sha {args.sha[:16]} disagrees with the sha in the core '
                      f'({in_core[:16]})', file=sys.stderr)
                return 1
        elif in_core:
            sha, how = in_core, 'sha-in-core'
        elif (elf := local_elf_for_core(args.core, args.search)):
            print(f'matched local build {elf} (not archived; archiving it)', file=sys.stderr)
            try:
                archive(args.device or 'unknown', 'found-local', elf=elf, bin=elf[:-4] + '.bin')
            except Exception as e:
                print(f'archiving failed ({e}); decoding anyway', file=sys.stderr)
            return subprocess.run(['esp-coredump', 'info_corefile', '--core-format',
                                   args.core_format, '-c', args.core, elf]).returncode
        elif args.device or args.at:
            try:
                sha = lookup(args.device, args.at)
            except ShaMismatch as e:
                print(e, file=sys.stderr)
                return 1
            how = f'device={args.device} at={args.at or "latest"}'
            print('WARNING: no archived sha found in the core; guessing the ELF from '
                  'the flash history. esp-coredump will reject it if it is wrong.',
                  file=sys.stderr)
        else:
            sha, how = None, ''
        if not sha:
            print('could not match this core to an archived ELF '
                  '(pass --sha, or --device/--at to guess from the flash history)',
                  file=sys.stderr)
            return 1
        print(f'matched build {sha[:8]} ({how})', file=sys.stderr)
        try:
            elf = extract(sha)
        except (ShaMismatch, FileNotFoundError) as e:
            print(e, file=sys.stderr)
            return 1
        try:
            return subprocess.run(['esp-coredump', 'info_corefile',
                                   '--core-format', args.core_format,
                                   '-c', args.core, elf]).returncode
        finally:
            os.unlink(elf)


if __name__ == '__main__':
    sys.exit(main())
