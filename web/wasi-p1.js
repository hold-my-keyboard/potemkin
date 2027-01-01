// Minimal browser WASI Preview 1 (wasi_snapshot_preview1) host shim backed by PotemkinWeb VFS.
// Allows running single-module WASI CLI tools (e.g. jaq.wasm, coreutils.wasm) inside the browser.

const ESUCCESS = 0;
const EBADF = 8;
const EINVAL = 28;
const ENOENT = 44;
const ENOSYS = 52;

const FILETYPE_UNKNOWN = 0;
const FILETYPE_CHAR = 2;
const FILETYPE_DIR = 3;
const FILETYPE_REGULAR = 4;
const FILETYPE_SYMLINK = 7;

class WasiExit extends Error {
  constructor(code) {
    super(`WASI exit ${code}`);
    this.code = code;
  }
}

function createWasiEnv(args, stdinBytes, sandbox, envEntries, stdoutChunks, stderrChunks) {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  let stdinPos = 0;

  const fds = new Map();
  fds.set(0, { kind: "stdin" });
  fds.set(1, { kind: "stdout" });
  fds.set(2, { kind: "stderr" });
  fds.set(3, { kind: "preopen", path: "/" });
  let nextFd = 4;

  const memRef = { memory: null };
  const view = () => new DataView(memRef.memory.buffer);
  const u8 = () => new Uint8Array(memRef.memory.buffer);

  const joinPath = (base, rel) => {
    if (rel.startsWith("/")) return rel;
    const b = base.endsWith("/") ? base : `${base}/`;
    return `${b}${rel}`;
  };

  const ftCode = (label) => {
    if (label === "dir") return FILETYPE_DIR;
    if (label === "file") return FILETYPE_REGULAR;
    if (label === "symlink") return FILETYPE_SYMLINK;
    if (label === "char") return FILETYPE_CHAR;
    return FILETYPE_UNKNOWN;
  };

  const wasi = {
    args_sizes_get(argcPtr, argvBufSizePtr) {
      view().setUint32(argcPtr, args.length, true);
      const total = args.reduce((acc, a) => acc + enc.encode(a).length + 1, 0);
      view().setUint32(argvBufSizePtr, total, true);
      return ESUCCESS;
    },
    args_get(argvPtr, argvBufPtr) {
      const mem = u8();
      const dv = view();
      let off = argvBufPtr;
      args.forEach((arg, idx) => {
        dv.setUint32(argvPtr + idx * 4, off, true);
        const bytes = enc.encode(arg);
        mem.set(bytes, off);
        off += bytes.length;
        mem[off++] = 0;
      });
      return ESUCCESS;
    },
    environ_sizes_get(countPtr, bufSizePtr) {
      view().setUint32(countPtr, envEntries.length, true);
      const total = envEntries.reduce((acc, e) => acc + enc.encode(e).length + 1, 0);
      view().setUint32(bufSizePtr, total, true);
      return ESUCCESS;
    },
    environ_get(environPtr, environBufPtr) {
      const mem = u8();
      const dv = view();
      let off = environBufPtr;
      envEntries.forEach((entry, idx) => {
        dv.setUint32(environPtr + idx * 4, off, true);
        const bytes = enc.encode(entry);
        mem.set(bytes, off);
        off += bytes.length;
        mem[off++] = 0;
      });
      return ESUCCESS;
    },
    clock_time_get(_id, _prec, timePtr) {
      const ns = BigInt(Math.floor(performance.timeOrigin * 1e6 + performance.now() * 1e6));
      view().setBigUint64(timePtr, ns, true);
      return ESUCCESS;
    },
    clock_res_get(_id, resPtr) {
      view().setBigUint64(resPtr, 1000n, true);
      return ESUCCESS;
    },
    random_get(bufPtr, bufLen) {
      const slice = u8().subarray(bufPtr, bufPtr + bufLen);
      crypto.getRandomValues(slice);
      return ESUCCESS;
    },
    fd_prestat_get(fd, prestatPtr) {
      const entry = fds.get(fd);
      if (!entry || entry.kind !== "preopen") return EBADF;
      const dv = view();
      dv.setUint8(prestatPtr, 0);
      dv.setUint32(prestatPtr + 4, enc.encode(entry.path).length, true);
      return ESUCCESS;
    },
    fd_prestat_dir_name(fd, pathPtr, pathLen) {
      const entry = fds.get(fd);
      if (!entry || entry.kind !== "preopen") return EBADF;
      const bytes = enc.encode(entry.path).subarray(0, pathLen);
      u8().set(bytes, pathPtr);
      return ESUCCESS;
    },
    fd_fdstat_get(fd, statPtr) {
      const entry = fds.get(fd);
      if (!entry) return EBADF;
      const dv = view();
      const kind = entry.kind === "preopen" || entry.kind === "dir" ? FILETYPE_DIR : entry.kind === "file" ? FILETYPE_REGULAR : FILETYPE_CHAR;
      dv.setUint8(statPtr, kind);
      dv.setUint16(statPtr + 2, 0, true);
      dv.setBigUint64(statPtr + 8, 0xffffffffffffffffn, true);
      dv.setBigUint64(statPtr + 16, 0xffffffffffffffffn, true);
      return ESUCCESS;
    },
    fd_fdstat_set_flags() {
      return ESUCCESS;
    },
    fd_read(fd, iovsPtr, iovsLen, nreadPtr) {
      const entry = fds.get(fd);
      if (!entry) return EBADF;
      const dv = view();
      const mem = u8();
      let total = 0;

      if (entry.kind === "stdin") {
        for (let i = 0; i < iovsLen; i += 1) {
          const ptr = dv.getUint32(iovsPtr + i * 8, true);
          const len = dv.getUint32(iovsPtr + i * 8 + 4, true);
          const take = Math.min(len, stdinBytes.length - stdinPos);
          if (take <= 0) break;
          mem.set(stdinBytes.subarray(stdinPos, stdinPos + take), ptr);
          stdinPos += take;
          total += take;
        }
        dv.setUint32(nreadPtr, total, true);
        return ESUCCESS;
      }
      if (entry.kind === "file") {
        for (let i = 0; i < iovsLen; i += 1) {
          const ptr = dv.getUint32(iovsPtr + i * 8, true);
          const len = dv.getUint32(iovsPtr + i * 8 + 4, true);
          const take = Math.min(len, entry.bytes.length - entry.pos);
          if (take <= 0) break;
          mem.set(entry.bytes.subarray(entry.pos, entry.pos + take), ptr);
          entry.pos += take;
          total += take;
        }
        dv.setUint32(nreadPtr, total, true);
        return ESUCCESS;
      }
      return EBADF;
    },
    fd_write(fd, iovsPtr, iovsLen, nwrittenPtr) {
      const entry = fds.get(fd);
      if (!entry) return EBADF;
      const dv = view();
      const mem = u8();
      let total = 0;

      for (let i = 0; i < iovsLen; i += 1) {
        const ptr = dv.getUint32(iovsPtr + i * 8, true);
        const len = dv.getUint32(iovsPtr + i * 8 + 4, true);
        const chunk = mem.slice(ptr, ptr + len);
        total += chunk.length;
        if (entry.kind === "stdout") {
          stdoutChunks.push(chunk);
        } else if (entry.kind === "stderr") {
          stderrChunks.push(chunk);
        } else if (entry.kind === "file") {
          const merged = new Uint8Array(Math.max(entry.bytes.length, entry.pos + chunk.length));
          merged.set(entry.bytes, 0);
          merged.set(chunk, entry.pos);
          entry.bytes = merged;
          entry.pos += chunk.length;
          entry.dirty = true;
        } else {
          return EBADF;
        }
      }
      dv.setUint32(nwrittenPtr, total, true);
      return ESUCCESS;
    },
    fd_seek(fd, offsetBig, whence, newOffPtr) {
      const entry = fds.get(fd);
      if (!entry || entry.kind !== "file") return EBADF;
      const offset = Number(offsetBig);
      let next = entry.pos;
      if (whence === 0) next = offset;
      else if (whence === 1) next = entry.pos + offset;
      else if (whence === 2) next = entry.bytes.length + offset;
      else return EINVAL;
      entry.pos = Math.max(0, next);
      view().setBigUint64(newOffPtr, BigInt(entry.pos), true);
      return ESUCCESS;
    },
    fd_close(fd) {
      const entry = fds.get(fd);
      if (!entry) return EBADF;
      if (entry.kind === "file" && entry.dirty) {
        try {
          sandbox.vfs_write_bytes(entry.path, entry.bytes);
        } catch {
          // ignore readonly write-back errors
        }
      }
      if (fd >= 4) fds.delete(fd);
      return ESUCCESS;
    },
    fd_sync() {
      return ESUCCESS;
    },
    fd_datasync() {
      return ESUCCESS;
    },
    fd_advise() {
      return ESUCCESS;
    },
    fd_filestat_set_size(fd, sizeBig) {
      const entry = fds.get(fd);
      if (!entry || entry.kind !== "file") return EBADF;
      const newSize = Math.max(0, Number(sizeBig));
      if (newSize < entry.bytes.length) {
        entry.bytes = entry.bytes.slice(0, newSize);
      } else if (newSize > entry.bytes.length) {
        const grown = new Uint8Array(newSize);
        grown.set(entry.bytes, 0);
        entry.bytes = grown;
      }
      entry.dirty = true;
      return ESUCCESS;
    },
    fd_filestat_get(fd, bufPtr) {
      const entry = fds.get(fd);
      if (!entry) return EBADF;
      const dv = view();
      dv.setBigUint64(bufPtr, 1n, true);
      dv.setBigUint64(bufPtr + 8, BigInt(fd + 1), true);
      const kind = entry.kind === "preopen" || entry.kind === "dir" ? FILETYPE_DIR : entry.kind === "file" ? FILETYPE_REGULAR : FILETYPE_CHAR;
      dv.setUint8(bufPtr + 16, kind);
      dv.setBigUint64(bufPtr + 24, 1n, true);
      dv.setBigUint64(bufPtr + 32, BigInt(entry.kind === "file" ? entry.bytes.length : 0), true);
      dv.setBigUint64(bufPtr + 40, 0n, true);
      dv.setBigUint64(bufPtr + 48, 0n, true);
      dv.setBigUint64(bufPtr + 56, 0n, true);
      return ESUCCESS;
    },
    path_open(dirFd, _dirFlags, pathPtr, pathLen, oflags, _rightsBase, _rightsInh, _fdFlags, fdOutPtr) {
      const base = fds.get(dirFd);
      if (!base || (base.kind !== "preopen" && base.kind !== "dir")) return EBADF;
      const rel = dec.decode(u8().subarray(pathPtr, pathPtr + pathLen));
      const fullPath = joinPath(base.path, rel);
      const create = (oflags & 1) !== 0;
      const trunc = (oflags & 8) !== 0;
      const isDir = (oflags & 2) !== 0;

      if (isDir) {
        try {
          const stat = JSON.parse(sandbox.vfs_stat_json(fullPath));
          if (stat.file_type !== "dir") return EINVAL;
          const fd = nextFd++;
          fds.set(fd, { kind: "dir", path: fullPath });
          view().setUint32(fdOutPtr, fd, true);
          return ESUCCESS;
        } catch {
          return ENOENT;
        }
      }

      let bytes = null;
      let dirty = false;
      try {
        bytes = trunc ? new Uint8Array(0) : sandbox.vfs_read_bytes(fullPath);
        if (trunc) dirty = true;
      } catch {
        if (create) {
          bytes = new Uint8Array(0);
          dirty = true;
        } else {
          return ENOENT;
        }
      }
      const fd = nextFd++;
      fds.set(fd, { kind: "file", path: fullPath, bytes, pos: 0, dirty });
      view().setUint32(fdOutPtr, fd, true);
      return ESUCCESS;
    },
    path_filestat_get(dirFd, _flags, pathPtr, pathLen, bufPtr) {
      const base = fds.get(dirFd);
      if (!base) return EBADF;
      const rel = dec.decode(u8().subarray(pathPtr, pathPtr + pathLen));
      const fullPath = joinPath(base.path, rel);
      try {
        const stat = JSON.parse(sandbox.vfs_stat_json(fullPath));
        const dv = view();
        dv.setBigUint64(bufPtr, 1n, true);
        dv.setBigUint64(bufPtr + 8, 100n, true);
        dv.setUint8(bufPtr + 16, ftCode(stat.file_type));
        dv.setBigUint64(bufPtr + 24, 1n, true);
        dv.setBigUint64(bufPtr + 32, BigInt(stat.len || 0), true);
        dv.setBigUint64(bufPtr + 40, 0n, true);
        dv.setBigUint64(bufPtr + 48, 0n, true);
        dv.setBigUint64(bufPtr + 56, 0n, true);
        return ESUCCESS;
      } catch {
        return ENOENT;
      }
    },
    path_create_directory(dirFd, pathPtr, pathLen) {
      const base = fds.get(dirFd);
      if (!base) return EBADF;
      const fullPath = joinPath(base.path, dec.decode(u8().subarray(pathPtr, pathPtr + pathLen)));
      try {
        sandbox.vfs_mkdir(fullPath);
        return ESUCCESS;
      } catch {
        return EINVAL;
      }
    },
    path_unlink_file(dirFd, pathPtr, pathLen) {
      const base = fds.get(dirFd);
      if (!base) return EBADF;
      const fullPath = joinPath(base.path, dec.decode(u8().subarray(pathPtr, pathPtr + pathLen)));
      try {
        sandbox.vfs_unlink(fullPath);
        return ESUCCESS;
      } catch {
        return ENOENT;
      }
    },
    path_remove_directory(dirFd, pathPtr, pathLen) {
      return wasi.path_unlink_file(dirFd, pathPtr, pathLen);
    },
    path_link() {
      return ENOSYS;
    },
    path_readlink() {
      return ENOENT;
    },
    path_rename() {
      return ENOSYS;
    },
    path_symlink() {
      return ENOSYS;
    },
    path_filestat_set_times() {
      return ESUCCESS;
    },
    fd_readdir(fd, bufPtr, bufLen, cookieBig, bufusedPtr) {
      const entry = fds.get(fd);
      if (!entry || (entry.kind !== "dir" && entry.kind !== "preopen")) return EBADF;
      let items = [];
      try {
        items = JSON.parse(sandbox.vfs_list_dir(entry.path));
      } catch {
        return ENOENT;
      }
      const start = Number(cookieBig);
      const dv = view();
      const mem = u8();
      let off = bufPtr;
      let written = 0;
      for (let i = start; i < items.length; i += 1) {
        const nameBytes = enc.encode(items[i].name);
        const need = 24 + nameBytes.length;
        if (written + need > bufLen) {
          written = bufLen;
          break;
        }
        dv.setBigUint64(off, BigInt(i + 1), true);
        dv.setBigUint64(off + 8, BigInt(i + 100), true);
        dv.setUint32(off + 16, nameBytes.length, true);
        dv.setUint8(off + 20, ftCode(items[i].file_type));
        mem.set(nameBytes, off + 24);
        off += need;
        written += need;
      }
      dv.setUint32(bufusedPtr, written, true);
      return ESUCCESS;
    },
    poll_oneoff(_inPtr, _outPtr, nsubs, neventsPtr) {
      view().setUint32(neventsPtr, Math.min(nsubs, 0), true);
      return ENOSYS;
    },
    proc_exit(code) {
      throw new WasiExit(code);
    },
    sched_yield() {
      return ESUCCESS;
    },
  };

  return { wasi, fds, memRef, view, u8 };
}

function concatBytes(chunks) {
  const len = chunks.reduce((s, c) => s + c.length, 0);
  const out = new Uint8Array(len);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

function bytesToB64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function b64ToBytes(b64) {
  if (!b64) return new Uint8Array(0);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function shellQuote(s) {
  return `'${String(s).replace(/'/g, "'\\''")}'`;
}

function makePotemkinProcImports(memRef, sandbox, compiledTools) {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const results = new Map();
  let nextHandle = 1;

  const runToolSync = (program, args, stdinBytes) => {
    const base = program.split("/").pop();
    const compiled = compiledTools.get(base);
    if (compiled) {
      const stdoutChunks = [];
      const stderrChunks = [];
      const envEntries = [
        `HOME=/home/${sandbox.user()}`,
        `USER=${sandbox.user()}`,
        `PWD=${sandbox.cwd()}`,
        "PATH=/usr/local/bin:/usr/bin:/bin",
      ];
      const env = createWasiEnv([base, ...args], stdinBytes, sandbox, envEntries, stdoutChunks, stderrChunks);
      const instance = new WebAssembly.Instance(compiled, {
        wasi_snapshot_preview1: env.wasi,
      });
      env.memRef.memory = instance.exports.memory;
      let exitCode = 0;
      try {
        if (typeof instance.exports._start === "function") {
          instance.exports._start();
        }
      } catch (err) {
        if (err instanceof WasiExit) exitCode = err.code;
        else throw err;
      } finally {
        for (const fd of Array.from(env.fds.keys())) {
          if (fd >= 4) env.wasi.fd_close(fd);
        }
      }
      return {
        code: exitCode,
        stdout_b64: bytesToB64(concatBytes(stdoutChunks)),
        stderr_b64: bytesToB64(concatBytes(stderrChunks)),
      };
    }

    // Handle piped stdin directly for common browser built-in filters when no file arg is given.
    const stdinText = dec.decode(stdinBytes);
    const hasFileArg = args.some((a) => !a.startsWith("-") && a !== "-");
    if (base === "cat" && !hasFileArg && stdinBytes.length > 0) {
      return {
        code: 0,
        stdout_b64: bytesToB64(stdinBytes),
        stderr_b64: "",
      };
    }

    const line = [base, ...args.map(shellQuote)].join(" ");
    const raw = sandbox.exec(line);
    const parsed = JSON.parse(raw);
    if (parsed.delegated) {
      return null;
    }
    const _unusedStdin = stdinText;
    return {
      code: parsed.exit_code || 0,
      stdout_b64: bytesToB64(enc.encode(parsed.stdout || "")),
      stderr_b64: bytesToB64(enc.encode(parsed.stderr || "")),
    };
  };

  return {
    host_spawn(reqPtr, reqLen, outLenPtr) {
      try {
        const mem = new Uint8Array(memRef.memory.buffer);
        const dv = new DataView(memRef.memory.buffer);
        const text = dec.decode(mem.subarray(reqPtr, reqPtr + reqLen));
        const req = JSON.parse(text);
        const stdinBytes = b64ToBytes(req.stdin_b64 || "");
        const resp = runToolSync(req.program || "", req.args || [], stdinBytes);
        if (!resp) {
          return -ENOENT;
        }
        const bytes = enc.encode(JSON.stringify(resp));
        const handle = nextHandle++;
        results.set(handle, bytes);
        dv.setUint32(outLenPtr, bytes.length, true);
        return handle;
      } catch {
        return -EINVAL;
      }
    },
    host_read_result(handle, outPtr, outCap) {
      const bytes = results.get(handle);
      if (!bytes) return -EBADF;
      if (outCap < bytes.length) return -42; // ENOBUFS
      new Uint8Array(memRef.memory.buffer).set(bytes, outPtr);
      results.delete(handle);
      return bytes.length;
    },
    host_getpid() {
      return 10;
    },
    host_stat(pathPtr, pathLen, _follow, outPtr) {
      try {
        const mem = new Uint8Array(memRef.memory.buffer);
        const dv = new DataView(memRef.memory.buffer);
        const path = dec.decode(mem.subarray(pathPtr, pathPtr + pathLen));
        const stat = JSON.parse(sandbox.vfs_stat_json(path));
        const mode = parseInt(stat.mode || "0", 8) || 0;
        const ftype =
          stat.file_type === "file" ? 1 :
          stat.file_type === "dir" ? 2 :
          stat.file_type === "symlink" ? 3 :
          stat.file_type === "char" ? 4 :
          stat.file_type === "block" ? 5 :
          stat.file_type === "fifo" ? 6 : 0;
        dv.setUint32(outPtr, mode, true);
        dv.setUint32(outPtr + 4, stat.uid || 0, true);
        dv.setUint32(outPtr + 8, stat.gid || 0, true);
        dv.setUint32(outPtr + 12, ftype, true);
        dv.setBigUint64(outPtr + 16, 1n, true);
        dv.setBigUint64(outPtr + 24, 1n, true);
        dv.setUint32(outPtr + 32, 1000, true);
        dv.setUint32(outPtr + 36, 1000, true);
        return 0;
      } catch {
        return -ENOENT;
      }
    },
  };
}

export async function runWasiP1Module(wasmBytesOrModule, args, stdinText, sandbox, compiledTools = new Map()) {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const stdinBytes = enc.encode(stdinText || "");
  const stdoutChunks = [];
  const stderrChunks = [];
  const envEntries = [
    `HOME=/home/${sandbox.user()}`,
    `USER=${sandbox.user()}`,
    `PWD=${sandbox.cwd()}`,
    "PATH=/usr/local/bin:/usr/bin:/bin",
  ];
  const env = createWasiEnv(args, stdinBytes, sandbox, envEntries, stdoutChunks, stderrChunks);
  const procImports = makePotemkinProcImports(env.memRef, sandbox, compiledTools);

  const imports = {
    wasi_snapshot_preview1: env.wasi,
    potemkin_proc: procImports,
  };
  const instantiated =
    wasmBytesOrModule instanceof WebAssembly.Module
      ? { instance: await WebAssembly.instantiate(wasmBytesOrModule, imports) }
      : await WebAssembly.instantiate(wasmBytesOrModule, imports);
  const { instance } = instantiated;
  env.memRef.memory = instance.exports.memory;

  let exitCode = 0;
  try {
    if (typeof instance.exports._start === "function") {
      instance.exports._start();
    }
  } catch (err) {
    if (err instanceof WasiExit) {
      exitCode = err.code;
    } else {
      throw err;
    }
  } finally {
    for (const fd of Array.from(env.fds.keys())) {
      if (fd >= 4) env.wasi.fd_close(fd);
    }
  }

  return {
    exit_code: exitCode,
    stdout: dec.decode(concatBytes(stdoutChunks)),
    stderr: dec.decode(concatBytes(stderrChunks)),
  };
}
