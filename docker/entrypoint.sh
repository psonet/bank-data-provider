#!/bin/busybox sh
# The SNP guest kernel carries the sev-guest driver, but a container's /dev is a
# fresh tmpfs holding only the standard nodes, so /dev/sev-guest is absent and
# `tee.platform = "snp"` cannot open the device. A node on a mounted volume is
# no use: volumes are mounted `nodev`, and opening a device there fails with
# EACCES. It has to be created here, in the container's own /dev.
#
# This mirrors the CoCo client in the ovh-tee repository, which does the same
# and for the same reason. Creating it from the image rather than from the pod
# command keeps the measured argv stable.
#
# Requires uid 0 *and* CAP_MKNOD: the capability alone is not enough, since a
# non-root process gets no effective capabilities without an ambient set
# (verified on an SEV-SNP node: uid 65534 with CAP_MKNOD added still gets
# EPERM). The image therefore keeps its non-root default and a deployment that
# wants the snp profile grants both. One that does not is unaffected: the block
# is skipped where the driver is absent, and only warns where it cannot write.
set -eu

# busybox ships as the bare binary with no applet symlinks, so applets are
# invoked through it. `[`, `case` and `echo` are shell builtins.
BB=/bin/busybox

if [ ! -e /dev/sev-guest ] && [ -e /sys/class/misc/sev-guest/dev ]; then
    if DEV="$("$BB" cat /sys/class/misc/sev-guest/dev 2>&1)"; then
        case "$DEV" in
        [0-9]*:[0-9]*)
            # Reported verbatim: EROFS, EEXIST behind a dangling symlink and
            # EPERM are different operator problems and must not be conflated.
            if ERR="$("$BB" mknod /dev/sev-guest c "${DEV%%:*}" "${DEV##*:}" 2>&1)"; then
                # 0600: creating the node needs uid 0, the server runs as that
                # same uid, and nothing else in the container opens it.
                "$BB" chmod 0600 /dev/sev-guest
                echo "[entrypoint] created /dev/sev-guest ($DEV)"
            else
                echo "[entrypoint] could not create /dev/sev-guest ($DEV): $ERR" >&2
                echo "[entrypoint] tee.platform = \"snp\" will fail to open the device" >&2
            fi
            ;;
        *)
            # Not MAJOR:MINOR. Guessing would create a node pointing somewhere
            # else and fail much later, in an ioctl, as something unrelated.
            echo "[entrypoint] unexpected sev-guest device numbers: '$DEV'" >&2
            ;;
        esac
    else
        echo "[entrypoint] could not read the sev-guest device numbers: $DEV" >&2
    fi
fi

exec /usr/local/bin/server "$@"
