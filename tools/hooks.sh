#!/bin/bash
# tools/hooks.sh
#
# Insert the KernelSU-Next manual-hook call sites into a 4.19 kernel tree.
# Written against KernelSU-Next legacy (commit e5f5ec99) and the MT6768 /
# earth tree (mt6768-dev lineage-24.0). Requires CONFIG_KSU_MANUAL_HOOK=y.
#
# Usage:  tools/hooks.sh [KERNEL_DIR] [--minimal]
#         KERNEL_DIR defaults to the current directory.
#         --minimal skips the init.rc read hook and the volume-key input hook.
#
# Safe to run twice: every insertion is skipped when it is already there.
# Any required insertion that cannot be placed is a hard error (exit 1), so a
# silent half-patched tree can never reach the compiler.
#
# Order matters: run this AFTER the SUSFS kernel patch. SUSFS also touches
# fs/stat.c and kernel/sys.c; the anchors below are function-scoped so they
# survive that, but the SUSFS patch's own edits must already be in place.

set -euo pipefail

KDIR="${1:-.}"
if [ "${KDIR}" = "--minimal" ]; then
	KDIR="."
	shift || true
fi
MINIMAL=0
for arg in "$@"; do
	[ "$arg" = "--minimal" ] && MINIMAL=1
done

if [ ! -d "$KDIR/fs" ] || [ ! -d "$KDIR/kernel" ]; then
	echo "ERROR: $KDIR does not look like a kernel tree" >&2
	exit 1
fi

python3 - "$KDIR" "$MINIMAL" <<'PYEOF'
import sys, os

kdir = sys.argv[1]
minimal = sys.argv[2] == "1"

# ---------------------------------------------------------------------------
# spec = (file, scope, anchor, where, text, marker, optional)
#   scope  : a line that identifies the function/area to search inside, or
#            None to search the whole file
#   anchor : the line the insertion is placed next to
#   where  : "before" or "after"
#   marker : a string that means "already applied"
# ---------------------------------------------------------------------------
STAT_EXTERN = """#ifdef CONFIG_KSU_MANUAL_HOOK
__attribute__((hot))
extern int ksu_handle_stat(int *dfd, const char __user **filename_user,
			int *flags);

extern void ksu_handle_newfstat_ret(unsigned int *fd, struct stat __user **statbuf_ptr);
#if defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_COMPAT_STAT64)
extern void ksu_handle_fstat64_ret(unsigned long *fd, struct stat64 __user **statbuf_ptr);
#endif
#endif

"""

EXEC_EXTERN = """#ifdef CONFIG_KSU_MANUAL_HOOK
__attribute__((hot))
extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,
			void *argv, void *envp, int *flags);
#endif

"""

OPEN_EXTERN = """#ifdef CONFIG_KSU_MANUAL_HOOK
__attribute__((hot))
extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,
			int *mode, int *flags);
#endif

"""

READ_EXTERN = """#ifdef CONFIG_KSU_MANUAL_HOOK
extern bool ksu_init_rc_hook __read_mostly;
extern __attribute__((cold)) void ksu_handle_sys_read(unsigned int fd);
#endif

"""

REBOOT_EXTERN = """#ifdef CONFIG_KSU_MANUAL_HOOK
extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,
			void __user **arg);
#endif

"""

SETRESUID_EXTERN = """#ifdef CONFIG_KSU_MANUAL_HOOK
extern int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid);
#endif

"""

INPUT_EXTERN = """#ifdef CONFIG_KSU_MANUAL_HOOK
extern bool ksu_input_hook __read_mostly;
extern __attribute__((cold)) int ksu_handle_input_handle_event(
			unsigned int *type, unsigned int *code, int *value);
#endif

"""

SPECS = [
    # ---- fs/stat.c ------------------------------------------------------
    ("fs/stat.c", None,
     "#if !defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_SYS_NEWFSTATAT)",
     "before", STAT_EXTERN, "extern int ksu_handle_stat", False),

    ("fs/stat.c", "SYSCALL_DEFINE4(newfstatat,",
     "error = vfs_fstatat(dfd, filename, &stat, flag);",
     "before",
     """#ifdef CONFIG_KSU_MANUAL_HOOK
	ksu_handle_stat(&dfd, &filename, &flag);
#endif
""", "#ifdef CONFIG_KSU_MANUAL_HOOK\n\tksu_handle_stat", False),

    ("fs/stat.c", "SYSCALL_DEFINE4(fstatat64,",
     "error = vfs_fstatat(dfd, filename, &stat, flag);",
     "before",
     """#ifdef CONFIG_KSU_MANUAL_HOOK // 32-bit su
	ksu_handle_stat(&dfd, &filename, &flag);
#endif
""", "CONFIG_KSU_MANUAL_HOOK // 32-bit su", False),

    ("fs/stat.c", "SYSCALL_DEFINE2(newfstat,",
     "error = cp_new_stat(&stat, statbuf);",
     "after",
     """#ifdef CONFIG_KSU_MANUAL_HOOK
	ksu_handle_newfstat_ret(&fd, &statbuf);
#endif
""", "ksu_handle_newfstat_ret(&fd", False),

    ("fs/stat.c", "SYSCALL_DEFINE2(fstat64,",
     "error = cp_new_stat64(&stat, statbuf);",
     "after",
     """#ifdef CONFIG_KSU_MANUAL_HOOK // for 32-bit
	ksu_handle_fstat64_ret(&fd, &statbuf);
#endif
""", "ksu_handle_fstat64_ret(&fd", False),

    # ---- fs/exec.c ------------------------------------------------------
    ("fs/exec.c", None,
     "int do_execve(struct filename *filename,",
     "before", EXEC_EXTERN, "extern int ksu_handle_execveat", False),

    ("fs/exec.c", "int do_execve(struct filename *filename,",
     "return do_execveat_common(AT_FDCWD, filename, argv, envp, 0);",
     "before",
     """#ifdef CONFIG_KSU_MANUAL_HOOK
	ksu_handle_execveat((int *)AT_FDCWD, &filename, &argv, &envp, 0);
#endif
""", "#ifdef CONFIG_KSU_MANUAL_HOOK\n\tksu_handle_execveat", False),

    ("fs/exec.c", "static int compat_do_execve(struct filename *filename,",
     "return do_execveat_common(AT_FDCWD, filename, argv, envp, 0);",
     "before",
     """#ifdef CONFIG_KSU_MANUAL_HOOK // 32-bit ksud and 32-on-64 support
	ksu_handle_execveat((int *)AT_FDCWD, &filename, &argv, &envp, 0);
#endif
""", "32-bit ksud and 32-on-64 support", False),

    # ---- fs/open.c ------------------------------------------------------
    ("fs/open.c", None,
     "SYSCALL_DEFINE3(faccessat, int, dfd, const char __user *, filename, int, mode)",
     "before", OPEN_EXTERN, "extern int ksu_handle_faccessat", False),

    ("fs/open.c", "SYSCALL_DEFINE3(faccessat,",
     "return do_faccessat(dfd, filename, mode);",
     "before",
     """#ifdef CONFIG_KSU_MANUAL_HOOK
	ksu_handle_faccessat(&dfd, &filename, &mode, NULL);
#endif
""", "ksu_handle_faccessat(&dfd", False),

    # ---- fs/read_write.c (init.rc hook) ---------------------------------
    ("fs/read_write.c", None,
     "SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)",
     "before", READ_EXTERN, "extern bool ksu_init_rc_hook", True),

    ("fs/read_write.c", "SYSCALL_DEFINE3(read,",
     "return ksys_read(fd, buf, count);",
     "before",
     """#ifdef CONFIG_KSU_MANUAL_HOOK
	if (unlikely(ksu_init_rc_hook))
		ksu_handle_sys_read(fd);
#endif
""", "ksu_handle_sys_read(fd);", True),

    # ---- kernel/reboot.c ------------------------------------------------
    ("kernel/reboot.c", None,
     "SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,",
     "before", REBOOT_EXTERN, "extern int ksu_handle_sys_reboot", False),

    ("kernel/reboot.c", "SYSCALL_DEFINE4(reboot,",
     "/* We only trust the superuser with rebooting the system. */",
     "before",
     """#ifdef CONFIG_KSU_MANUAL_HOOK
	ksu_handle_sys_reboot(magic1, magic2, cmd, &arg);
#endif
""", "ksu_handle_sys_reboot(magic1", False),

    # ---- kernel/sys.c ---------------------------------------------------
    ("kernel/sys.c", None,
     "long __sys_setresuid(uid_t ruid, uid_t euid, uid_t suid)",
     "before", SETRESUID_EXTERN, "extern int ksu_handle_setresuid", False),

    ("kernel/sys.c", "long __sys_setresuid(uid_t ruid, uid_t euid, uid_t suid)",
     "kruid = make_kuid(ns, ruid);",
     "before",
     """#ifdef CONFIG_KSU_MANUAL_HOOK
	ksu_handle_setresuid(current_uid().val, ruid);
#endif
""", "ksu_handle_setresuid(current_uid().val, ruid);", False),

    # ---- drivers/input/input.c (volume key) -----------------------------
    ("drivers/input/input.c", None,
     "void input_event(struct input_dev *dev,",
     "before", INPUT_EXTERN, "extern bool ksu_input_hook", True),

    ("drivers/input/input.c", "void input_event(struct input_dev *dev,",
     "if (is_event_supported(type, dev->evbit, EV_MAX))",
     "before",
     """#ifdef CONFIG_KSU_MANUAL_HOOK
	if (unlikely(ksu_input_hook))
		ksu_handle_input_handle_event(&type, &code, &value);
#endif
""", "ksu_handle_input_handle_event(&type", True),
]

patched = skipped = failed = 0

for rel, scope, anchor, where, text, marker, optional in SPECS:
    if optional and minimal:
        continue
    path = os.path.join(kdir, rel)
    if not os.path.isfile(path):
        print("FAIL  %-24s file not found" % rel)
        failed += 1
        continue
    with open(path) as f:
        content = f.read()
    if marker in content:
        print("skip  %-24s already applied" % rel)
        skipped += 1
        continue
    lines = content.splitlines(keepends=True)

    start = 0
    if scope is not None:
        hits = [i for i, l in enumerate(lines) if l.lstrip().startswith(scope)]
        if len(hits) != 1:
            print("FAIL  %-24s scope %r matched %d times (need exactly 1)"
                  % (rel, scope, len(hits)))
            failed += 1
            continue
        start = hits[0] + 1

    idx = None
    for i in range(start, len(lines)):
        if anchor in lines[i]:
            idx = i
            break
    if idx is None:
        print("FAIL  %-24s anchor %r not found after scope" % (rel, anchor))
        failed += 1
        continue

    if where == "before":
        lines.insert(idx, text)
    else:
        lines.insert(idx + 1, text)
    with open(path, "w") as f:
        f.writelines(lines)
    print("patch %-24s %s" % (rel, where))
    patched += 1

print("\npatched %d, skipped %d, failed %d" % (patched, skipped, failed))
sys.exit(1 if failed else 0)
PYEOF
