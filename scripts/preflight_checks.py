"""Portable preflight checks using Git, Docker and CMake's actual source graph."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def docker_ready(timeout=20):
    try:
        subprocess.run(['docker', 'info'], check=True, timeout=timeout,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError('Docker unavailable or readiness probe timed out') from exc


def whitespace(root, base=None):
    # Inspect both committed changes to be pushed and staged/unstaged changes.
    # A first push without an upstream must identify its review base explicitly.
    if base is not None:
        # Freeze a commit identity before checking it; a descendant or unrelated
        # override must not silently collapse/broaden the requested push range.
        try:
            ancestor = subprocess.check_output(
                ['git', 'rev-parse', '--verify', '--end-of-options', base + '^{commit}'],
                cwd=root, text=True, stderr=subprocess.PIPE).strip()
            subprocess.run(['git', 'merge-base', '--is-ancestor', ancestor, 'HEAD'],
                           cwd=root, check=True, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as exc:
            raise RuntimeError('PREFLIGHT_BASE must resolve to an ancestor of HEAD') from exc
    else:
        ancestor = subprocess.check_output(
            ['git', 'merge-base', 'HEAD', '@{upstream}'], cwd=root, text=True).strip()
    subprocess.run(['git', 'diff', '--check', ancestor, 'HEAD'], cwd=root, check=True)
    subprocess.run(['git', 'diff', '--cached', '--check'], cwd=root, check=True)
    subprocess.run(['git', 'diff', '--check', 'HEAD'], cwd=root, check=True)


def unbuilt_tests(root):
    root = Path(root).resolve()
    tracked = subprocess.check_output(
        ['git', 'ls-files', '-z', 'unittests/'],
        cwd=root).decode().split('\0')
    expected = {str((root / p).resolve()) for p in tracked
                if Path(p).suffix.lower() in {'.c', '.cc', '.cpp', '.cxx'}}
    # The dylib lifecycle target lives in top-level CMake. Monero generators
    # and Core checks (including the plan adapter test) are standalone host programs.
    expected.difference_update(str(root / 'unittests' / name) for name in (
        'emulator/lifecycle.cpp', 'firmware/monero_core_verify.cpp',
        'firmware/monero_tx_core_verify.cpp', 'firmware/monero_vectors_gen.c',
        'firmware/monero_plan_adapter_test.cpp'))
    with tempfile.TemporaryDirectory(prefix='kk-preflight-cmake-') as tmp:
        project = Path(tmp)
        # Preserve repository-root paths used by the actual test definitions.
        for name in ('lib', 'include', 'deps', 'fuzzer', 'tools'):
            if (root / name).exists():
                (project / name).symlink_to(root / name, target_is_directory=True)
        # Configure the real test CMake tree for both variants. No dependencies
        # are linked or firmware compiled: only translation-unit membership is
        # checked. Actual set/list/if/add_subdirectory semantics are retained.
        (project / 'CMakeLists.txt').write_text('''cmake_minimum_required(VERSION 3.16)
project(preflight_sources LANGUAGES C CXX)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
function(target_link_libraries)
endfunction()
file(COPY "${FIRMWARE_ROOT}/unittests" DESTINATION ".")
add_subdirectory(unittests)
''')
        built = set()
        for btc, full in [('OFF', 'ON'), ('ON', 'OFF')]:
            subprocess.run(['cmake', '-S', str(project), '-B', str(project),
                            '-DCMAKE_C_COMPILER=clang', '-DCMAKE_CXX_COMPILER=clang++',
                            '-C', str(Path(__file__).resolve().parents[1] / 'cmake/caches/emulator.cmake'),
                            '-DCMAKE_BUILD_TYPE=Debug', '-G', 'Unix Makefiles', '-DFIRMWARE_ROOT=' + str(root),
                            '-DKK_BITCOIN_ONLY=' + btc, '-DKK_MONERO=' + full,
                            '-DKK_ZCASH_PRIVACY=' + full], check=True, stdout=subprocess.DEVNULL)
            commands = json.loads((project / 'compile_commands.json').read_text())
            plan = subprocess.check_output(['make', '-n', 'all'], cwd=project, text=True)
            built.update(str((Path(c['directory']) / c['file']).resolve()) for c in commands
                         if ' -o ' + c['command'].rsplit(' -o ', 1)[1] + '\n' in plan)
        built = {p.replace(str(project.resolve()) + os.sep, str(root) + os.sep, 1) for p in built}
    return sorted(str(Path(p).relative_to(root)) for p in expected - built)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('check', choices=['docker', 'sources', 'whitespace'])
    args = parser.parse_args()
    try:
        if args.check == 'docker':
            docker_ready()
        elif args.check == 'whitespace':
            whitespace(Path.cwd(), os.environ.get('PREFLIGHT_BASE'))
        else:
            missing = unbuilt_tests(Path.cwd())
            if missing:
                raise RuntimeError('Test sources absent from CMake targets: ' + ', '.join(missing))
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as exc:
        parser.exit(1, str(exc) + '\n')


if __name__ == '__main__':
    main()
