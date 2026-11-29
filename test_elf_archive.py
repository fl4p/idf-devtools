"""Unit tests for elf_archive: artifact derivation, app_desc parsing, dedup,
retention pruning, coredump sha auto-match, and extract round-trip.

No hardware/IDF needed; the only external dep is the `zstd` CLI (tests that
need it skip if it's absent).

    python3 -m unittest test_elf_archive
"""
import hashlib
import json
import os
import shutil
import struct
import tempfile
import time
import unittest

import elf_archive as ea

HAVE_ZSTD = shutil.which("zstd") is not None


def make_bin(sha_hex, version="v1.2.3", project="proj"):
    """A minimal blob carrying an esp_app_desc_t: magic@0, version@0x10,
    project@0x30, app_elf_sha256@0x90."""
    buf = bytearray(0x100)
    struct.pack_into("<I", buf, 0, ea.APP_DESC_MAGIC)
    buf[0x10:0x10 + len(version)] = version.encode()
    buf[0x30:0x30 + len(project)] = project.encode()
    buf[0x90:0x90 + 32] = bytes.fromhex(sha_hex)
    return bytes(buf)


class ElfArchiveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        # redirect the archive at the module globals (resolved from cwd/env at import)
        ea.ARCHIVE_DIR = os.path.join(self.tmp, "arch")
        ea.BLOBS_DIR = os.path.join(ea.ARCHIVE_DIR, "blobs")
        ea.INDEX = os.path.join(ea.ARCHIVE_DIR, "index.jsonl")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, name, data=b"ELFDATA-0123456789"):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    # --- app_desc / artifact resolution ----------------------------------
    def test_read_app_desc(self):
        sha = "ab" * 32
        p = self._write("fw.bin", make_bin(sha, version="numble-288-gdeadbee"))
        d = ea.read_app_desc(p)
        self.assertEqual(d["version"], "numble-288-gdeadbee")
        self.assertEqual(d["sha"], sha)
        self.assertEqual(d["project"], "proj")

    def test_default_artifacts_from_project_description(self):
        bd = os.path.join(self.tmp, "build")
        os.makedirs(bd)
        json.dump({"app_elf": "x.elf", "app_bin": "x.bin"},
                  open(os.path.join(bd, "project_description.json"), "w"))
        elf, bin = ea.default_artifacts(bd)
        self.assertEqual(os.path.basename(elf), "x.elf")
        self.assertEqual(os.path.basename(bin), "x.bin")

    def test_default_artifacts_glob_fallback(self):
        bd = os.path.join(self.tmp, "b2")
        os.makedirs(bd)
        open(os.path.join(bd, "only.elf"), "wb").close()
        elf, _ = ea.default_artifacts(bd)
        self.assertEqual(os.path.basename(elf), "only.elf")

    # --- archive: dedup + index + round-trip ------------------------------
    @unittest.skipUnless(HAVE_ZSTD, "zstd CLI not installed")
    def test_archive_dedup_and_index(self):
        data = b"ELFDATA-0123456789"
        sha = hashlib.sha256(data).hexdigest()
        elf = self._write("fw.elf", data)
        bin = self._write("fw.bin", make_bin(sha))
        ea.archive("devA", "serial", elf=elf, bin=bin, when="2026-01-01T00:00:00", background=False)
        ea.archive("devB", "ota", elf=elf, bin=bin, when="2026-01-02T00:00:00", background=False)
        blobs = [n for n in os.listdir(ea.BLOBS_DIR) if n.endswith(".elf.zst")]
        self.assertEqual(len(blobs), 1, "same build must dedup to one blob")
        self.assertEqual(len(ea._read_index()), 2, "but each flash is its own index line")

    @unittest.skipUnless(HAVE_ZSTD, "zstd CLI not installed")
    def test_extract_roundtrip(self):
        payload = b"\x7fELF" + os.urandom(4096)
        sha = hashlib.sha256(payload).hexdigest()  # app_elf_sha256 = sha256(ELF)
        elf = self._write("fw.elf", payload)
        bin = self._write("fw.bin", make_bin(sha))
        ea.archive("dev", "serial", elf=elf, bin=bin, background=False)
        out = ea.extract(sha, os.path.join(self.tmp, "out.elf"))
        self.assertEqual(open(out, "rb").read(), payload)
        # a 16-hex prefix (what the firmware's RTC record carries) also works
        out = ea.extract(sha[:16], os.path.join(self.tmp, "out2.elf"))
        self.assertEqual(open(out, "rb").read(), payload)

    @unittest.skipUnless(HAVE_ZSTD, "zstd CLI not installed")
    def test_extract_rejects_wrong_elf(self):
        # blob whose ELF does not hash to the recorded sha (archive() no longer makes one)
        sha = "22" * 32
        elf = self._write("fw.elf", b"\x7fELF" + os.urandom(64))
        os.makedirs(ea.BLOBS_DIR)
        json.dump({"sha": sha}, open(os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.json"), "w"))
        ea._compress(elf, os.path.join(ea.BLOBS_DIR, "x.tmp"),
                     os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.elf.zst"))
        with self.assertRaises(ea.ShaMismatch):
            ea.extract(sha, os.path.join(self.tmp, "bad.elf"))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "bad.elf")))
        # same first 8 hex, different build: must not select this blob
        with self.assertRaises(ea.ShaMismatch):
            ea.extract("22222222" + "33" * 4)
        self.assertIsNone(ea.lookup(sha="22222222" + "33" * 4))

    # --- retention pruning ------------------------------------------------
    def test_prune_keeps_newest(self):
        os.makedirs(ea.BLOBS_DIR)
        with open(ea.INDEX, "w") as idx:
            for i in range(5):
                sha = f"{i:02d}" + "a" * 62
                open(os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.elf.zst"), "wb").close()
                json.dump({"sha": sha}, open(os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.json"), "w"))
                idx.write(json.dumps(dict(ts=f"2026-01-0{i+1}T00:00:00", device="d",
                                          method="ota", version=f"v{i}", sha=sha)) + "\n")
        ea.prune(keep=3)
        kept = sorted(n.split(".")[0] for n in os.listdir(ea.BLOBS_DIR) if n.endswith(".elf.zst"))
        self.assertEqual(kept, ["02aaaaaa", "03aaaaaa", "04aaaaaa"])
        self.assertEqual(len(ea._read_index()), 5, "index history is kept intact")

    def test_prune_keeps_last_builds_per_device(self):
        os.makedirs(ea.BLOBS_DIR)
        with open(ea.INDEX, "w") as idx:
            for i in range(6):
                dev = "live" if i < 2 else "bench"
                sha = f"{i:02d}" + "b" * 62
                open(os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.elf.zst"), "wb").close()
                idx.write(json.dumps(dict(ts=f"2026-01-0{i+1}T00:00:00", device=dev,
                                          method="ota", version=f"v{i}", sha=sha)) + "\n")
        ea.prune(keep=2, per_device=1)
        kept = sorted(n.split(".")[0] for n in os.listdir(ea.BLOBS_DIR))
        self.assertEqual(kept, ["01bbbbbb", "04bbbbbb", "05bbbbbb"])

    def _arch(self, root, mode=0o755):
        d = os.path.join(root, "elf-archive")
        os.makedirs(d)
        open(os.path.join(d, "index.jsonl"), "w").close()
        os.chmod(d, mode)
        return os.path.realpath(d)

    def _find_from(self, cwd):
        old = os.getcwd()
        try:
            os.chdir(cwd)
            return os.path.realpath(ea._find_archive_dir([cwd]))
        finally:
            os.chdir(old)

    def _repo(self, *sub):
        root = os.path.join(self.tmp, "proj")
        os.makedirs(os.path.join(root, ".git"), exist_ok=True)
        d = os.path.join(root, *sub)
        os.makedirs(d, exist_ok=True)
        return root, d

    def test_find_archive_dir_from_subdir(self):
        root, sub = self._repo("a", "b")
        arch = self._arch(root)
        self.assertEqual(self._find_from(sub), arch)

    def test_find_archive_dir_through_submodule(self):
        root, sub = self._repo("etc", "tool")
        open(os.path.join(sub, ".git"), "w").write("gitdir: ../../.git/modules/etc/tool\n")
        arch = self._arch(root)
        self.assertEqual(self._find_from(sub), arch)

    def test_find_archive_dir_stops_at_repo_root(self):
        self._arch(self.tmp)  # planted above the repo / above a non-repo dir
        _, sub = self._repo("a")
        self.assertEqual(self._find_from(sub), os.path.realpath(os.path.join(sub, "elf-archive")))
        x = os.path.join(self.tmp, "x")
        os.makedirs(x)
        self.assertEqual(self._find_from(x), os.path.realpath(os.path.join(x, "elf-archive")))

    def _worktree(self):
        main, _ = self._repo()
        wt = os.path.join(self.tmp, "wt")
        os.makedirs(wt)
        open(os.path.join(wt, ".git"), "w").write(f"gitdir: {main}/.git/worktrees/wt\n")
        return main, wt

    def test_find_archive_dir_worktree_uses_main_checkout(self):
        main, wt = self._worktree()
        arch = self._arch(main)
        self._arch(wt)  # a stray archive a worktree started before the fix
        self.assertEqual(self._find_from(wt), arch)

    def test_find_archive_dir_worktree_never_starts_its_own(self):
        main, wt = self._worktree()
        self.assertEqual(self._find_from(wt), os.path.realpath(os.path.join(main, "elf-archive")))

    def test_find_archive_dir_relative_gitdir(self):
        main, wt = self._worktree()
        arch = self._arch(main)
        sub = os.path.join(wt, "etc", "tool")
        os.makedirs(sub)
        open(os.path.join(sub, ".git"), "w").write("gitdir: ../../../proj/.git/worktrees/wt/modules/etc/tool\n")
        self.assertEqual(self._find_from(sub), arch)

    def test_find_archive_dir_untrusted_main_not_used(self):
        main, wt = self._worktree()
        self._arch(main, 0o777)
        self.assertEqual(self._find_from(wt), os.path.realpath(os.path.join(wt, "elf-archive")))

    def test_find_archive_dir_missing_main_not_used(self):
        wt = os.path.join(self.tmp, "wt2")
        os.makedirs(wt)
        open(os.path.join(wt, ".git"), "w").write(f"gitdir: {self.tmp}/gone/.git/worktrees/wt2\n")
        self.assertEqual(self._find_from(wt), os.path.realpath(os.path.join(wt, "elf-archive")))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "gone")))

    def test_find_archive_dir_submodule_of_worktree(self):
        main, wt = self._worktree()
        arch = self._arch(main)
        sub = os.path.join(wt, "etc", "tool")
        os.makedirs(sub)
        open(os.path.join(sub, ".git"), "w").write(f"gitdir: {main}/.git/worktrees/wt/modules/etc/tool\n")
        self.assertEqual(self._find_from(sub), arch)

    def test_find_archive_dir_skips_writable(self):
        root, sub = self._repo("a")
        self._arch(root, 0o777)
        self.assertEqual(self._find_from(sub), os.path.realpath(os.path.join(sub, "elf-archive")))

    # --- coredump auto-match ---------------------------------------------
    def test_sha_from_elf_core_note(self):
        os.makedirs(ea.BLOBS_DIR)
        sha = "d5" * 32
        json.dump({"sha": sha}, open(os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.json"), "w"))
        open(os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.elf.zst"), "wb").close()
        core = os.path.join(self.tmp, "core.bin")
        note = (struct.pack("<III", 19, 72, 0x204A) + b"ESP_CORE_DUMP_INFO\x00\x00"
                + struct.pack("<I", 0x90104) + sha.encode() + b"\x00" * 4)
        open(core, "wb").write(b"\xa5" * 64 + note)
        self.assertEqual(ea.sha_from_core(core), sha)
        self.assertEqual(ea.core_sha_hex(open(core, "rb").read()), sha)

    def test_sha_from_core(self):
        os.makedirs(ea.BLOBS_DIR)
        sha = "fe" * 32
        json.dump({"sha": sha}, open(os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.json"), "w"))
        core = os.path.join(self.tmp, "core.bin")
        open(core, "wb").write(b"\x00" * 100 + bytes.fromhex(sha) + b"\xff" * 50)
        # meta without a blob (failed compression) matches nothing
        self.assertIsNone(ea.sha_from_core(core))
        open(os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.elf.zst"), "wb").close()
        self.assertEqual(ea.sha_from_core(core), sha)
        # the ELF-format core stores it as 64 hex characters
        open(core, "wb").write(b"\x00" * 100 + sha.encode() + b"\xff" * 50)
        self.assertEqual(ea.sha_from_core(core), sha)
        # a core with no known sha matches nothing
        open(core, "wb").write(b"\x5a" * 200)
        self.assertIsNone(ea.sha_from_core(core))

    def test_lookup_latest_for_device(self):
        os.makedirs(ea.BLOBS_DIR)
        with open(ea.INDEX, "w") as idx:
            for ts, dev, sha in [("2026-01-01T00:00:00", "flat", "aa" * 32),
                                 ("2026-01-03T00:00:00", "flat", "bb" * 32),
                                 ("2026-01-02T00:00:00", "fry", "cc" * 32)]:
                idx.write(json.dumps(dict(ts=ts, device=dev, method="ota",
                                          version="v", sha=sha)) + "\n")
        # blob must exist for sha lookup to resolve
        open(os.path.join(ea.BLOBS_DIR, "bbbbbbbb.elf.zst"), "wb").close()
        json.dump({"sha": "bb" * 32}, open(os.path.join(ea.BLOBS_DIR, "bbbbbbbb.json"), "w"))
        self.assertEqual(ea.lookup(sha="bb" * 8), "bb" * 32)
        self.assertEqual(ea.lookup(device="flat"), "bb" * 32)
        self.assertEqual(ea.lookup(device="flat", at="2026-01-02T00:00:00"), "aa" * 32)

    # --- image/ELF pairing (the build dir may be rebuilt after the flash) -----
    def _build(self, version, bd="build"):
        """A consistent build dir: ELF + .bin whose app_elf_sha256 is the ELF's hash."""
        bd = os.path.join(self.tmp, bd)
        os.makedirs(bd, exist_ok=True)
        payload = b"\x7fELF" + version.encode() + os.urandom(2048)
        open(os.path.join(bd, "fw.elf"), "wb").write(payload)
        sha = hashlib.sha256(payload).hexdigest()
        open(os.path.join(bd, "fw.bin"), "wb").write(make_bin(sha, version=version))
        return bd, payload, sha

    @unittest.skipUnless(HAVE_ZSTD, "zstd CLI not installed")
    def test_rebuild_after_flash_not_filed_under_flashed_version(self):
        # known-bad (2026-11-29): v1286 was flashed, the build dir was rebuilt to v1289
        # before archive() ran; the row recorded v1286 with v1289's sha and ELF
        bd, _, _ = self._build("v1286")
        self._build("v1289")
        ea.archive("fry", "ota-mqtt", version="v1286", build_dir=bd, background=False)
        rows = ea._read_index()
        self.assertFalse([r for r in rows if r["version"] == "v1286"],
                         "v1286 must not be logged against another build's sha")
        self.assertFalse(os.path.isdir(ea.BLOBS_DIR) and os.listdir(ea.BLOBS_DIR))

    @unittest.skipUnless(HAVE_ZSTD, "zstd CLI not installed")
    def test_snapshot_survives_rebuild(self):
        bd, payload, sha = self._build("v1286")
        with ea.snapshot(build_dir=bd) as snap:
            self.assertTrue(snap.verified)
            self._build("v1289")  # rebuilt during the OTA
            e = ea.archive("fry", "ota-mqtt", version="v1286", snap=snap, background=False)
        self.assertEqual((e["sha"], e["version"]), (sha, "v1286"))
        self.assertEqual(open(ea.extract(sha), "rb").read(), payload)
        self.assertIsNone(ea.row_problem(ea._read_index()[-1]))

    @unittest.skipUnless(HAVE_ZSTD, "zstd CLI not installed")
    def test_background_compresses_private_copy(self):
        bd, payload, sha = self._build("v1")
        snap = ea.snapshot(build_dir=bd)
        ea.archive("dev", "serial", snap=snap, background=True)
        snap.close()
        self._build("v2")  # the build dir ELF changes while the worker runs
        blob = os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.elf.zst")
        for _ in range(200):
            if os.path.exists(blob):
                break
            time.sleep(0.05)
        self.assertEqual(open(ea.extract(sha), "rb").read(), payload)
        self.assertEqual([n for n in os.listdir(ea.BLOBS_DIR) if n.endswith(".tmp")], [])

    @unittest.skipUnless(HAVE_ZSTD, "zstd CLI not installed")
    def test_background_without_snapshot_ignores_later_rebuild(self):
        # old worker read the build-dir ELF after archive() returned
        bd, payload, sha = self._build("v1")
        ea.archive("dev", "serial", build_dir=bd, background=True)
        self._build("v2")
        blob = os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.elf.zst")
        for _ in range(200):
            if os.path.exists(blob) and not os.path.exists(blob + ".tmp"):
                break
            time.sleep(0.05)
        time.sleep(0.2)
        self.assertEqual(open(ea.extract(sha), "rb").read(), payload)

    def test_snapshot_refuses_mismatched_pair(self):
        bd, _, _ = self._build("v1")
        open(os.path.join(bd, "fw.elf"), "wb").write(b"\x7fELF-relinked")  # mid-rebuild
        snaps = lambda: {n for n in os.listdir(tempfile.gettempdir()) if n.startswith("elf-snap-")}
        before = snaps()
        with self.assertRaises(ea.ShaMismatch):
            ea.snapshot(build_dir=bd)
        self.assertIsNone(ea.archive("dev", "serial", build_dir=bd, background=False))
        self.assertEqual(ea._read_index(), [])
        self.assertEqual(snaps() - before, set(), "a refused snapshot leaves no copy behind")

    @unittest.skipUnless(HAVE_ZSTD, "zstd CLI not installed")
    def test_stale_marker_does_not_block_forever(self):
        bd, payload, sha = self._build("v1")
        os.makedirs(ea.BLOBS_DIR)
        src = os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.elf.zst.src.tmp")
        open(src, "wb").close()
        self.assertIsNotNone(ea.archive("dev", "serial", build_dir=bd, background=False))
        self.assertFalse(os.path.exists(os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.elf.zst")),
                         "a fresh marker means another run compresses it")
        old = time.time() - ea.STALE_S - 1
        os.utime(src, (old, old))
        ea.archive("dev", "serial", build_dir=bd, background=False)
        self.assertEqual(open(ea.extract(sha), "rb").read(), payload)
        self.assertFalse(os.path.exists(src))

    def test_snapshot_of_bin_finds_elf_beside_it(self):
        bd, payload, sha = self._build("v1", bd="elsewhere")
        with ea.snapshot(os.path.join(bd, "fw.bin")) as snap:
            self.assertEqual(open(snap.elf, "rb").read(), payload)

    def test_snapshot_without_app_sha_is_unverified(self):
        bd = os.path.join(self.tmp, "nosha")
        os.makedirs(bd)
        open(os.path.join(bd, "fw.elf"), "wb").write(b"\x7fELF")
        open(os.path.join(bd, "fw.bin"), "wb").write(make_bin("00" * 32))
        with ea.snapshot(build_dir=bd) as snap:
            self.assertFalse(snap.verified)
            self.assertEqual(snap.desc["sha"], hashlib.sha256(b"\x7fELF").hexdigest())

    def _row(self, version, meta_version, sha="ab" * 32, dev="fry"):
        os.makedirs(ea.BLOBS_DIR, exist_ok=True)
        json.dump({"sha": sha, "version": meta_version},
                  open(os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.json"), "w"))
        open(os.path.join(ea.BLOBS_DIR, f"{sha[:8]}.elf.zst"), "wb").close()
        with open(ea.INDEX, "a") as f:
            f.write(json.dumps(dict(ts="2026-11-29T10:49:54", device=dev, method="ota-mqtt",
                                    version=version, sha=sha)) + "\n")

    def test_lookup_and_verify_flag_row_of_other_build(self):
        self._row("v1286", "v1289")
        self.assertIn("v1289", ea.row_problem(ea._read_index()[0]))
        with self.assertRaises(ea.ShaMismatch):
            ea.lookup(device="fry")
        self.assertEqual(ea.verify(), 1)
        self.assertEqual(ea.lookup(sha="ab" * 8), "ab" * 32, "the blob itself is its sha's build")

    def test_verify_clean(self):
        self._row("v1", "v1")
        self.assertIsNone(ea.row_problem(ea._read_index()[0]))
        self.assertEqual(ea.lookup(device="fry"), "ab" * 32)
        self.assertEqual(ea.verify(), 0)


if __name__ == "__main__":
    unittest.main()
