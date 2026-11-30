# idf-devtools

Small, project-agnostic host-side tools for ESP-IDF / ESP32 development:
build/flash helpers, firmware-ELF archiving for coredump symbolication, and
partition forensics. Each script stands alone (Python stdlib + a couple of
common deps); nothing here is tied to a specific firmware.

## Tools

| tool | what it does | deps |
|---|---|---|
| `elf_archive.py` | Archive the build ELF on every flash, deduped by `app_elf_sha256`, so a later coredump can be symbolicated against the exact image. Auto-matches a core to its ELF. | `zstd` |
| `elf_archive_ext.py` | idf.py extension that calls `elf_archive.py` automatically after `flash`/`app-flash`. | — |
| `nvs_dump.py` | Parse/inspect an ESP32 NVS partition binary. | stdlib |
| `flash-diff.sh` | Incremental `esptool write_flash --diff-with`, offsets read from `flasher_args.json`. | `esptool ≥ 5.2` |
| `provision.py` | Build a LittleFS image from a config dir and write it with `parttool.py`. | `littlefs-python` |
| `peek_symbols.py` | Resolve a firmware symbol (`name[.field][+off]`) to an address, or list symbols. DWARF member access. | `pyelftools` (member access only) |
| `rts.py` | Pulse a serial port's RTS line (board reset). | `pyserial` |
| `image_layout.py` | Where an app image's flash-mapped segments sit against the 64 KB MMU page: how far rodata may grow or shrink before the code segment moves a page (which defeats a differential OTA), and free space in the app partition. Optional checks for CI. | stdlib |

## ELF archive + coredump workflow

`esp-coredump` is SHA-gated: a dump only decodes against the *exact* build ELF.
This keeps that ELF around per flash.

**Activate the auto-archive hook** (any ESP-IDF project, no per-project file):

```bash
export IDF_EXTRA_ACTIONS_PATH=/path/to/idf-devtools   # idf.py loads *_ext.py from here
export ELF_ARCHIVE_DEVICE=myboard                     # optional label (else the serial-port name)
idf.py flash monitor                                  # archives the ELF after flashing
```

Each unique build is stored once as `elf-archive/blobs/<sha8>.elf.zst`
(`zstd -19`, ~3.6× smaller); every flash appends a `{ts, device, method,
version, sha}` line to `elf-archive/index.jsonl`. The ELF and `.bin` are first
copied out of the build dir together, and the ELF is stored only when it hashes to
the `.bin`'s `app_elf_sha256` and the image is the version the caller flashed;
otherwise nothing is stored or logged. Compression then runs detached on that
private copy, so it never blocks the flash and a rebuild cannot change it. That copy
(`blobs/<sha8>.elf.zst.src.tmp`, held under an flock while compressing) is deleted only
once the blob is in place and decompresses to it; a copy left by a failed or killed
compression is resumed by the next `store`/`archive` (and `extract` reads it meanwhile).
The flash hook snapshots the image before flashing and archives it only when the flash
succeeds. A flash whose ELF could not be stored is still logged, so `verify` reports it;
storing a build with its row and pruning hold `elf-archive/.lock`, so a prune never
drops a build another run just stored. Retention keeps the newest `ELF_ARCHIVE_KEEP` (30)
builds plus the last `ELF_ARCHIVE_KEEP_PER_DEVICE` (3) builds of every device,
so a burst of bench flashes cannot evict what another device runs, plus the
`ELF_ARCHIVE_KEEP_UNINDEXED` (20) newest stored builds that no index row names.
Every pruned build is logged in `pruned.jsonl`.

**Symbolicate a coredump** — it auto-matches the ELF by the sha embedded in the
dump (raw bytes, or the hex string in an ELF-format core's `ESP_CORE_DUMP_INFO` note):

```bash
python3 elf_archive.py decode coredump.bin                # auto-match
python3 elf_archive.py decode --device myboard core.bin   # fallback: latest build for a device
python3 elf_archive.py list                               # flash history
python3 elf_archive.py find --device myboard -o fw.elf    # extract an archived ELF
python3 elf_archive.py verify [--deep]                    # problems below, exit 1
python3 elf_archive.py store --bin build/fw.bin --foreground  # store without a flash row, exit 1 if not stored
```

`find`/`decode --device` refuse a flash event whose sha holds another build's ELF
(recorded version differs from the archived build's); `list` marks such rows with `!`.
`verify` lists them (`MISMATCH`), plus builds retention keeps whose ELF is missing
although the prune log never pruned them (`LOST`), and `.src.tmp` copies no run is
compressing (`ORPHAN`); `--deep` also re-hashes every blob. It lists stored builds
without a row (`UNINDEXED`, `list` shows them as `(stored)`) and counts missing ELFs of
rows older than the prune log (`UNVERIFIED`: pruned or lost, cannot tell).

OTA pushers can archive directly: `import elf_archive; elf_archive.archive(name, method='ota')`.
A pusher that serves the image for minutes should take `snap = elf_archive.snapshot(bin)`
when it picks the image, call `elf_archive.store(snap)` before it sends anything (a push
that dies midway then still leaves the ELF; returns the sha, None on failure), serve
`snap.bin`, and pass `snap=snap` to `archive()`: the build dir may be rebuilt before the
push ends. A build script can run `elf_archive.py store --foreground` on each image it
produces.

### Config (env)
- `ELF_ARCHIVE_DIR` — archive location (default: the first `elf-archive/` with an
  `index.jsonl`, owned by you and not group/world-writable, in the cwd or its parents up to
  the git repo root, then likewise from this script (the superproject when vendored),
  else `./elf-archive`).
- `ELF_ARCHIVE_DEVICE` — device label for the index (the hook also honors `FUGU_DEVICE`).
- `ELF_ARCHIVE_KEEP` — retention cap, builds (default 30).
- `ELF_ARCHIVE_KEEP_PER_DEVICE` — builds always kept per device (default 3).
- `ELF_ARCHIVE_KEEP_UNINDEXED` — stored builds without an index row kept, newest by
  file mtime (default 20, ~9.7 MB each for a 35 MB ELF, ~200 MB at most).

## Install

No install needed — run the scripts directly. Optionally `pip install -e .`
puts `elf-archive`, `nvs-dump`, `provision`, and `peek-symbols` on `PATH`.

## Tests

`python3 -m unittest test_elf_archive` covers the archiver logic (dedup,
retention pruning, coredump sha auto-match, artifact derivation, round-trip, image/ELF
pairing across a rebuild, index verification, failed/killed compression, store without a
row, the flash hook).
Needs the `zstd` CLI; CI runs it on every push.

## License

Apache-2.0.
