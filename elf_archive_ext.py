"""idf.py extension: archive the build ELF after `flash`/`app-flash`.

Wraps the stock flash callbacks so a serial flash records the project's build
ELF via elf_archive.py, letting a later coredump be symbolicated against the
exact image. Activate by putting this directory on IDF_EXTRA_ACTIONS_PATH:

    export IDF_EXTRA_ACTIONS_PATH=/path/to/idf-devtools

idf.py imports every module ending in `_ext` from those dirs. The device name
comes from $ELF_ARCHIVE_DEVICE (or $FUGU_DEVICE); absent that, the serial-port
basename is used. The archive lives at $ELF_ARCHIVE_DIR, else ./elf-archive.

The image and its ELF are snapshotted before flashing and that snapshot is
archived once the flash succeeds (nothing is logged when it raises). Best-effort:
a failure prints a WARNING and never blocks a build or flash.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _warn(e):
    print(f'elf-archive: WARNING this flash is not archived ({e}); a coredump of it will not decode')


def _snapshot(global_args):
    try:
        import elf_archive
        return elf_archive.snapshot(build_dir=getattr(global_args, 'build_dir', None) or 'build')
    except Exception as e:
        _warn(e)
        return None


def _archive(global_args, snap):
    try:
        import elf_archive
        dev = os.environ.get('ELF_ARCHIVE_DEVICE') or os.environ.get('FUGU_DEVICE')
        if not dev:
            port = getattr(global_args, 'port', None)
            dev = os.path.basename(port) if port else 'serial'
        if not elf_archive.archive(dev, 'serial', snap=snap):
            _warn('see the ERROR above')
    except Exception as e:
        _warn(e)
    finally:
        snap.close()


def action_extensions(base_actions, project_path):
    # Wrap the stock callbacks in place: IDF 6 rejects extensions that redefine existing actions.
    for name in ('flash', 'app-flash'):
        base = base_actions.get('actions', {}).get(name)
        if not base or 'callback' not in base:
            continue
        orig = base['callback']

        def make(orig_cb):
            def wrapped(action_name, ctx, global_args, **action_args):
                snap = _snapshot(global_args)  # the image about to be flashed
                try:
                    orig_cb(action_name, ctx, global_args, **action_args)
                except BaseException:
                    if snap:
                        snap.close()
                    raise
                if snap:
                    _archive(global_args, snap)
            return wrapped

        base['callback'] = make(orig)
    return {'version': '1', 'actions': {}}
