#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${POTEMKIN_PACKS_CACHE:-${PACKS_DIR}/cache}"
SRC_DIR="${CACHE_DIR}/src"
BUILD_ROOT="${CACHE_DIR}/build/python"
DEPS_BUILD="${BUILD_ROOT}/deps"
DEPS_PREFIX="${DEPS_BUILD}/prefix"
WASI_BUILD="${BUILD_ROOT}/wasi"
NATIVE_BUILD="${BUILD_ROOT}/native"
DIST_DIR="${CACHE_DIR}/dist/python"

CPYTHON_VERSION="3.14.10"
CPYTHON_TAG="v${CPYTHON_VERSION}"
CPYTHON_TARBALL="Python-${CPYTHON_VERSION}.tar.xz"
CPYTHON_URL="https://www.python.org/ftp/python/${CPYTHON_VERSION}/${CPYTHON_TARBALL}"
CPYTHON_SHA256="de414a57119abef52784d8993e341d53aed635fc2b05c2607d9f98a2c5b72032"

ZLIB_VERSION="1.3.1"
ZLIB_TARBALL="zlib-${ZLIB_VERSION}.tar.gz"
ZLIB_URL="https://github.com/madler/zlib/releases/download/v${ZLIB_VERSION}/${ZLIB_TARBALL}"
ZLIB_SHA256="9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23"

SQLITE_YEAR="2025"
SQLITE_AUTOCONF="sqlite-autoconf-3490100"
SQLITE_TARBALL="${SQLITE_AUTOCONF}.tar.gz"
SQLITE_URL="https://sqlite.org/${SQLITE_YEAR}/${SQLITE_TARBALL}"
SQLITE_SHA256="106642d8ccb36c5f7323b64e4152e9b719f7c0215acf5bfeac3d5e7f97b59254"

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${file}" | awk '{print $1}'
  else
    echo "ERROR: neither sha256sum nor shasum found" >&2
    exit 1
  fi
}

fetch_and_verify() {
  local url="$1"
  local dest="$2"
  local expected_sha="$3"
  if [[ ! -f "${dest}" ]] || [[ "$(sha256_file "${dest}")" != "${expected_sha}" ]]; then
    echo "[python] Downloading $(basename "${dest}")..."
    curl -fsSL --retry 3 -o "${dest}.tmp" "${url}"
    mv "${dest}.tmp" "${dest}"
  fi
  local actual
  actual="$(sha256_file "${dest}")"
  if [[ "${actual}" != "${expected_sha}" ]]; then
    echo "ERROR: SHA-256 mismatch for ${dest}" >&2
    echo "  expected: ${expected_sha}" >&2
    echo "  actual:   ${actual}" >&2
    exit 1
  fi
}

detect_cpus() {
  if command -v nproc >/dev/null 2>&1; then
    nproc
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n hw.ncpu
  else
    echo 4
  fi
}

JOBS="${PYTHON_BUILD_JOBS:-$(detect_cpus)}"

if [[ -z "${WASI_SDK_PATH:-}" ]] || [[ -z "${WASM_TOOLS_BIN:-}" ]]; then
  eval "$("${PACKS_DIR}/scripts/fetch-toolchain.sh" --print-env)"
fi

WASI_SYSROOT="${WASI_SDK_PATH}/share/wasi-sysroot"
WASI_CC="${WASI_SDK_PATH}/bin/clang --sysroot=${WASI_SYSROOT}"
WASI_CPP="${WASI_SDK_PATH}/bin/clang-cpp --sysroot=${WASI_SYSROOT}"
WASI_CXX="${WASI_SDK_PATH}/bin/clang++ --sysroot=${WASI_SYSROOT}"
WASI_AR="${WASI_SDK_PATH}/bin/llvm-ar"
WASI_RANLIB="${WASI_SDK_PATH}/bin/ranlib"

mkdir -p "${SRC_DIR}" "${DEPS_BUILD}" "${DEPS_PREFIX}/include" "${DEPS_PREFIX}/lib/pkgconfig" "${WASI_BUILD}" "${DIST_DIR}"

echo "[python] Fetching & verifying pinned sources (CPython ${CPYTHON_VERSION}, zlib ${ZLIB_VERSION}, sqlite ${SQLITE_AUTOCONF})..."
fetch_and_verify "${CPYTHON_URL}" "${SRC_DIR}/${CPYTHON_TARBALL}" "${CPYTHON_SHA256}"
fetch_and_verify "${ZLIB_URL}" "${SRC_DIR}/${ZLIB_TARBALL}" "${ZLIB_SHA256}"
fetch_and_verify "${SQLITE_URL}" "${SRC_DIR}/${SQLITE_TARBALL}" "${SQLITE_SHA256}"

CPYTHON_SRC="${SRC_DIR}/Python-${CPYTHON_VERSION}"
if [[ ! -f "${CPYTHON_SRC}/configure" ]]; then
  echo "[python] Extracting ${CPYTHON_TARBALL}..."
  rm -rf "${CPYTHON_SRC}"
  tar -xJf "${SRC_DIR}/${CPYTHON_TARBALL}" -C "${SRC_DIR}"
fi

# Resolve host build python matching CPython 3.14.x (required by --with-build-python).
BUILD_PYTHON=""
if command -v python3 >/dev/null 2>&1; then
  if python3 -c 'import sys; sys.exit(0 if sys.version_info[:2] == (3, 14) else 1)' >/dev/null 2>&1; then
    BUILD_PYTHON="$(command -v python3)"
  fi
fi
if [[ -z "${BUILD_PYTHON}" ]] && command -v python3.14 >/dev/null 2>&1; then
  BUILD_PYTHON="$(command -v python3.14)"
fi
if [[ -z "${BUILD_PYTHON}" ]]; then
  echo "[python] Host Python 3.14 not found; building native build-python in ${NATIVE_BUILD}..."
  mkdir -p "${NATIVE_BUILD}"
  (
    cd "${NATIVE_BUILD}"
    "${CPYTHON_SRC}/configure" --disable-test-modules
    make -j"${JOBS}" all
  )
  BUILD_PYTHON="${NATIVE_BUILD}/python"
fi
echo "[python] Using build-python: ${BUILD_PYTHON} ($("${BUILD_PYTHON}" --version))"

# 1. Build static zlib for wasm32-wasip1
if [[ ! -f "${DEPS_PREFIX}/lib/libz.a" ]]; then
  echo "[python] Building static zlib ${ZLIB_VERSION} for wasm32-wasip1..."
  rm -rf "${DEPS_BUILD}/zlib-${ZLIB_VERSION}"
  tar -xzf "${SRC_DIR}/${ZLIB_TARBALL}" -C "${DEPS_BUILD}"
  (
    cd "${DEPS_BUILD}/zlib-${ZLIB_VERSION}"
    CHOST=wasm32-wasip1 \
      CC="${WASI_CC}" \
      AR="${WASI_AR}" \
      RANLIB="${WASI_RANLIB}" \
      CFLAGS="-O3" \
      ./configure --prefix="${DEPS_PREFIX}" --static
    make -j"${JOBS}" libz.a
    make install
  )
fi

# 2. Build static sqlite3 for wasm32-wasip1
if [[ ! -f "${DEPS_PREFIX}/lib/libsqlite3.a" ]]; then
  echo "[python] Building static sqlite3 (${SQLITE_AUTOCONF}) for wasm32-wasip1..."
  rm -rf "${DEPS_BUILD}/${SQLITE_AUTOCONF}"
  tar -xzf "${SRC_DIR}/${SQLITE_TARBALL}" -C "${DEPS_BUILD}"
  (
    cd "${DEPS_BUILD}/${SQLITE_AUTOCONF}"
    ${WASI_CC} -O3 -c sqlite3.c -o sqlite3.o \
      -DSQLITE_THREADSAFE=0 \
      -DSQLITE_OMIT_LOAD_EXTENSION=1 \
      -DSQLITE_OMIT_WAL=1 \
      -DSQLITE_TEMP_STORE=2 \
      -D_WASI_EMULATED_GETPID \
      -D_WASI_EMULATED_SIGNAL \
      -D_WASI_EMULATED_PROCESS_CLOCKS \
      -DHAVE_NANOSLEEP=1 \
      -DHAVE_USLEEP=1
    "${WASI_AR}" rcs "${DEPS_PREFIX}/lib/libsqlite3.a" sqlite3.o
    cp sqlite3.h sqlite3ext.h "${DEPS_PREFIX}/include/"
    cat > "${DEPS_PREFIX}/lib/pkgconfig/sqlite3.pc" <<EOF
prefix=${DEPS_PREFIX}
exec_prefix=\${prefix}
libdir=\${prefix}/lib
includedir=\${prefix}/include

Name: SQLite
Description: SQL database engine (WASI static build)
Version: 3.49.1
Libs: -L\${libdir} -lsqlite3
Cflags: -I\${includedir}
EOF
  )
fi

# 3. Install built-in _potemkin extension source + Setup.local
cp "${SCRIPT_DIR}/Modules/_potemkin.c" "${CPYTHON_SRC}/Modules/_potemkin.c"

rm -rf "${WASI_BUILD}"
mkdir -p "${WASI_BUILD}/Modules"
cat > "${WASI_BUILD}/Modules/Setup.local" <<'EOF'
# Potemkin frozen host-import bridge module (potemkin_proc, potemkin_net)
*static*
_potemkin _potemkin.c
EOF

BUILD_TRIPLET="$("${CPYTHON_SRC}/config.guess")"
echo "[python] Configuring CPython ${CPYTHON_VERSION} for wasm32-wasip1 (build=${BUILD_TRIPLET})..."
(
  cd "${WASI_BUILD}"
  export CC="${WASI_CC}"
  export CPP="${WASI_CPP}"
  export CXX="${WASI_CXX}"
  export AR="${WASI_AR}"
  export RANLIB="${WASI_RANLIB}"
  export CONFIG_SITE="${CPYTHON_SRC}/Tools/wasm/wasi/config.site-wasm32-wasi"
  export PKG_CONFIG_PATH=""
  export PKG_CONFIG_LIBDIR="${DEPS_PREFIX}/lib/pkgconfig:${WASI_SYSROOT}/lib/pkgconfig:${WASI_SYSROOT}/share/pkgconfig"
  export PKG_CONFIG_SYSROOT_DIR=""
  export ZLIB_CFLAGS="-I${DEPS_PREFIX}/include"
  export ZLIB_LIBS="-L${DEPS_PREFIX}/lib -lz"
  export LIBSQLITE3_CFLAGS="-I${DEPS_PREFIX}/include"
  export LIBSQLITE3_LIBS="-L${DEPS_PREFIX}/lib -lsqlite3"
  export CPPFLAGS="-I${DEPS_PREFIX}/include"
  export LDFLAGS="-L${DEPS_PREFIX}/lib"

  "${CPYTHON_SRC}/configure" \
    --host=wasm32-wasip1 \
    --build="${BUILD_TRIPLET}" \
    --with-build-python="${BUILD_PYTHON}" \
    --prefix=/usr \
    --disable-ipv6 \
    --disable-test-modules

  echo "[python] Compiling python.wasm (-j${JOBS})..."
  make -j"${JOBS}" all
)

WASM_OUT="${DIST_DIR}/python3.wasm"
cp "${WASI_BUILD}/python.wasm" "${WASM_OUT}"
if [[ -n "${WASM_TOOLS_BIN:-}" ]] && [[ -x "${WASM_TOOLS_BIN}" ]]; then
  echo "[python] Stripping debug/custom sections with wasm-tools..."
  "${WASM_TOOLS_BIN}" strip -o "${WASM_OUT}.stripped" "${WASM_OUT}"
  mv "${WASM_OUT}.stripped" "${WASM_OUT}"
fi

# 4. Package deterministic ustar overlays:
#    - stdlib.tar mounted at /usr/lib/python3.14 (excludes test/, __pycache__/, sitecustomize.py)
#    - lib_test.tar mounted at /usr/lib/python3.14/test (for Phase 5 P5.5 regrtest conformance)
echo "[python] Packaging deterministic ustar stdlib.tar and lib_test.tar..."
"${BUILD_PYTHON}" - "${CPYTHON_SRC}" "${WASI_BUILD}" "${DIST_DIR}" <<'PYEOF'
import os
import pathlib
import sys
import tarfile

cpython_src = pathlib.Path(sys.argv[1])
wasi_build = pathlib.Path(sys.argv[2])
dist_dir = pathlib.Path(sys.argv[3])

lib_dir = cpython_src / "Lib"
sysconfig_dirs = sorted((wasi_build / "build").glob("lib.wasi-wasm32-*"))
if len(sysconfig_dirs) != 1:
    raise RuntimeError(f"Expected 1 sysconfig build dir under {wasi_build / 'build'}, got {sysconfig_dirs}")
sysconfig_dir = sysconfig_dirs[0]


def make_info(arcname: str, *, is_dir: bool, size: int = 0, mode: int = 0o644) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=arcname)
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    if is_dir:
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
        info.size = 0
    else:
        info.type = tarfile.REGTYPE
        info.mode = mode
        info.size = size
    return info


def build_stdlib_tar(out_path: pathlib.Path) -> tuple[int, int]:
    entries: list[tuple[str, pathlib.Path | None, bool]] = []
    seen_dirs: set[str] = set()

    def ensure_parent_dirs(rel_posix: str) -> None:
        parts = rel_posix.split("/")[:-1]
        cur = ""
        for part in parts:
            cur = f"{cur}/{part}" if cur else part
            if cur not in seen_dirs:
                seen_dirs.add(cur)
                entries.append((cur, None, True))

    for root, dirs, files in os.walk(lib_dir):
        root_path = pathlib.Path(root)
        rel_root = root_path.relative_to(lib_dir)
        # Prune __pycache__, test/, and sitecustomize.py
        dirs[:] = sorted(
            d for d in dirs
            if d != "__pycache__" and not (rel_root == pathlib.Path(".") and d == "test")
        )
        for d in dirs:
            rel_dir = (rel_root / d).as_posix()
            if rel_dir not in seen_dirs:
                seen_dirs.add(rel_dir)
                entries.append((rel_dir, None, True))
        for fname in sorted(files):
            if fname.endswith((".pyc", ".pyo")):
                continue
            if rel_root == pathlib.Path(".") and fname == "sitecustomize.py":
                continue
            fpath = root_path / fname
            rel_file = (rel_root / fname).as_posix()
            ensure_parent_dirs(rel_file)
            entries.append((rel_file, fpath, False))

    # Add generated WASI sysconfig metadata files + empty site-packages dir
    for extra_name in (
        "_sysconfigdata__wasi_wasm32-wasi.py",
        "_sysconfig_vars__wasi_wasm32-wasi.json",
        "build-details.json",
    ):
        extra_path = sysconfig_dir / extra_name
        if extra_path.is_file():
            entries.append((extra_name, extra_path, False))

    if "site-packages" not in seen_dirs:
        seen_dirs.add("site-packages")
        entries.append(("site-packages", None, True))

    entries.sort(key=lambda item: item[0])
    file_count = 0
    dir_count = 0
    tmp_path = out_path.with_suffix(".tar.tmp")
    with tarfile.open(tmp_path, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for arcname, src_path, is_dir in entries:
            if is_dir:
                tf.addfile(make_info(arcname, is_dir=True))
                dir_count += 1
            else:
                assert src_path is not None
                data = src_path.read_bytes()
                mode = 0o755 if os.access(src_path, os.X_OK) else 0o644
                import io
                tf.addfile(make_info(arcname, is_dir=False, size=len(data), mode=mode), io.BytesIO(data))
                file_count += 1
    tmp_path.replace(out_path)
    return file_count, dir_count


def build_lib_test_tar(out_path: pathlib.Path) -> tuple[int, int]:
    test_dir = lib_dir / "test"
    entries: list[tuple[str, pathlib.Path | None, bool]] = []
    seen_dirs: set[str] = set()

    for root, dirs, files in os.walk(test_dir):
        root_path = pathlib.Path(root)
        rel_root = root_path.relative_to(test_dir)
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for d in dirs:
            rel_dir = (rel_root / d).as_posix()
            if rel_dir not in seen_dirs:
                seen_dirs.add(rel_dir)
                entries.append((rel_dir, None, True))
        for fname in sorted(files):
            if fname.endswith((".pyc", ".pyo")):
                continue
            fpath = root_path / fname
            rel_file = (rel_root / fname).as_posix()
            entries.append((rel_file, fpath, False))

    entries.sort(key=lambda item: item[0])
    file_count = 0
    dir_count = 0
    tmp_path = out_path.with_suffix(".tar.tmp")
    with tarfile.open(tmp_path, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for arcname, src_path, is_dir in entries:
            if is_dir:
                tf.addfile(make_info(arcname, is_dir=True))
                dir_count += 1
            else:
                assert src_path is not None
                data = src_path.read_bytes()
                mode = 0o755 if os.access(src_path, os.X_OK) else 0o644
                import io
                tf.addfile(make_info(arcname, is_dir=False, size=len(data), mode=mode), io.BytesIO(data))
                file_count += 1
    tmp_path.replace(out_path)
    return file_count, dir_count


s_files, s_dirs = build_stdlib_tar(dist_dir / "stdlib.tar")
t_files, t_dirs = build_lib_test_tar(dist_dir / "lib_test.tar")
print(f"[python] stdlib.tar: {s_files} files, {s_dirs} dirs")
print(f"[python] lib_test.tar: {t_files} files, {t_dirs} dirs")
PYEOF

SHA_WASM="$(sha256_file "${WASM_OUT}")"
SHA_STDLIB="$(sha256_file "${DIST_DIR}/stdlib.tar")"
SHA_TEST="$(sha256_file "${DIST_DIR}/lib_test.tar")"

cat > "${DIST_DIR}/manifest.json" <<EOF
{
  "id": "python",
  "version": "${CPYTHON_VERSION}",
  "license": "PSF-2.0",
  "binaries": [
    {
      "id": "python3",
      "rel_path": "python3.wasm",
      "sha256": "${SHA_WASM}",
      "target": "wasip1",
      "symlinks": ["python3", "python", "python3.14"]
    }
  ],
  "overlays": [
    {
      "vfs_mount_point": "/usr/lib/python3.14",
      "archive_rel_path": "stdlib.tar",
      "sha256": "${SHA_STDLIB}"
    }
  ]
}
EOF

cat > "${DIST_DIR}/manifest-test.json" <<EOF
{
  "id": "python",
  "version": "${CPYTHON_VERSION}",
  "license": "PSF-2.0",
  "binaries": [
    {
      "id": "python3",
      "rel_path": "python3.wasm",
      "sha256": "${SHA_WASM}",
      "target": "wasip1",
      "symlinks": ["python3", "python", "python3.14"]
    }
  ],
  "overlays": [
    {
      "vfs_mount_point": "/usr/lib/python3.14",
      "archive_rel_path": "stdlib.tar",
      "sha256": "${SHA_STDLIB}"
    },
    {
      "vfs_mount_point": "/usr/lib/python3.14/test",
      "archive_rel_path": "lib_test.tar",
      "sha256": "${SHA_TEST}"
    }
  ]
}
EOF

echo "[python] Build complete:"
ls -lh "${WASM_OUT}" "${DIST_DIR}/stdlib.tar" "${DIST_DIR}/lib_test.tar" "${DIST_DIR}/manifest.json" "${DIST_DIR}/manifest-test.json"
echo "[python] sha256 python3.wasm = ${SHA_WASM}"
echo "[python] sha256 stdlib.tar   = ${SHA_STDLIB}"
echo "[python] sha256 lib_test.tar = ${SHA_TEST}"
