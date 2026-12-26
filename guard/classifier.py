"""One message per process. No input is read until the filter is active."""
import ctypes as c
import os
import resource
import sys

lib = c.CDLL("libseccomp.so.2")
lib.seccomp_init.restype = c.c_void_p
lib.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]


class Comparison(c.Structure):
    _fields_ = [("arg", c.c_uint), ("op", c.c_int),
                ("a", c.c_uint64), ("b", c.c_uint64)]


def isolate():
    if sys.platform != "linux" or set(os.environ) - {"LC_CTYPE"} or not sys.flags.isolated:
        raise RuntimeError()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (1, 1))
    resource.setrlimit(resource.RLIMIT_AS, (64 << 20, 64 << 20))
    # Default KILL_PROCESS. The only I/O allowed is stdin -> stdout.
    ctx = c.c_void_p(lib.seccomp_init(c.c_uint32(0x80000000)))
    if not ctx:
        raise RuntimeError()
    for name, fd in [(b"read", 0), (b"write", 1), (b"brk", None),
                     (b"exit", None), (b"exit_group", None)]:
        nr = lib.seccomp_syscall_resolve_name(name)
        cmp = Comparison(0, 4, fd or 0, 0)  # SCMP_CMP_EQ
        if nr < 0 or lib.seccomp_rule_add_array(
                ctx, 0x7fff0000, nr, int(fd is not None), c.byref(cmp)):
            raise RuntimeError()
    if lib.seccomp_load(ctx):
        raise RuntimeError()


def classify(data):
    words = data.lower().split()
    matches = [code for code, word in [(b"M", b"meeting"), (b"I", b"invoice"),
                                        (b"S", b"support")] if word in words]
    return matches[0] if len(matches) == 1 else b"O"


isolate()
data = bytearray()
while len(data) <= 24000:
    part = os.read(0, 4096)
    if not part:
        break
    data.extend(part)
if not 0 < len(data) <= 24000:
    os._exit(1)
os._exit(0 if os.write(1, classify(data)) == 1 else 1)
