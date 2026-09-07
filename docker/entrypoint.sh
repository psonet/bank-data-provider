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
# Needs CAP_MKNOD and a uid that may use it. The image still defaults to a
# non-root user: a deployment that wants the snp profile grants both, and one
# that does not is unaffected -- the block below is skipped when the driver is
# absent, and only warns when the capability is.
set -eu

# busybox is shipped as the bare binary with no applet symlinks, so every
# applet is invoked through it. `[` and `echo` are shell builtins.
BB=/bin/busybox

if [ ! -e /dev/sev-guest ] && [ -e /sys/class/misc/sev-guest/dev ]; then
    DEV="$("$BB" cat /sys/class/misc/sev-guest/dev)"
    if "$BB" mknod /dev/sev-guest c "${DEV%%:*}" "${DEV##*:}" 2>/dev/null; then
        # 0600, not the 0666 the CoCo client uses: creating the node needs
        # CAP_MKNOD, which in practice means uid 0, and the server that opens
        # it runs as that same uid. Nothing else in the container needs it.
        "$BB" chmod 0600 /dev/sev-guest
        echo "[entrypoint] created /dev/sev-guest (${DEV})"
    else
        echo "[entrypoint] could not create /dev/sev-guest (${DEV}): needs CAP_MKNOD" >&2
        echo "[entrypoint] tee.platform = \"snp\" will fail to open the device" >&2
    fi
fi

exec /usr/local/bin/server "$@"
