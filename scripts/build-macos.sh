#!/bin/sh
# Configure + build the no-libcrypto OpenSSH client for macOS arm64.
# Out-of-tree build in .work/build-macos; installs to dist/ssh/aarch64-apple-darwin/bin.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$script_dir/lock.sh"
root_dir=$(CDPATH= cd -- "$script_dir/.." && pwd -P)

OPENSSH_VERSION=$(lock_field openssh version)
test -n "$OPENSSH_VERSION"

export MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-14.0}
sh "$script_dir/fetch-sources.sh" >/dev/null
src_dir=$root_dir/.work/openssh-patched
rm -rf "$src_dir"
cp -Rp "$root_dir/.work/sources/openssh-${OPENSSH_VERSION}" "$src_dir"
(cd "$src_dir" && patch -p1 < "$root_dir/patches/openssh/0001-owned-help-footer.patch")
build_dir=$root_dir/.work/build-macos
dest_dir=$root_dir/dist/ssh/aarch64-apple-darwin/bin
mkdir -p "$build_dir" "$dest_dir"

# The fleet CPU floor for macOS arm64; -g -O2 is autoconf's default. A build directory
# configured with other flags is configured again.
cflags="-g -O2 -mcpu=apple-m1"
if [ ! -f "$build_dir/config.status" ] || [ "$(cat "$build_dir/.cflags" 2>/dev/null)" != "$cflags" ]; then
    (cd "$build_dir" && CFLAGS="$cflags" "$src_dir/configure" --without-openssl \
        --with-mantype=doc --disable-strip)
    printf '%s\n' "$cflags" > "$build_dir/.cflags"
fi
rm -f "$build_dir/sftp.o" "$build_dir/scp.o"
make -C "$build_dir" -j"$(sysctl -n hw.ncpu)" SSH_PROGRAM=ssh ssh ssh-keygen ssh-agent ssh-add sftp scp

for b in ssh ssh-keygen ssh-agent ssh-add sftp scp; do
    test -x "$build_dir/$b"
    cp -f "$build_dir/$b" "$dest_dir/$b"
done
strip_bin=$(xcrun --sdk macosx --find strip)
"$strip_bin" "$dest_dir"/ssh "$dest_dir"/ssh-keygen \
    "$dest_dir"/ssh-agent "$dest_dir"/ssh-add "$dest_dir"/sftp "$dest_dir"/scp
codesign -s - "$dest_dir"/ssh "$dest_dir"/ssh-keygen "$dest_dir"/ssh-agent \
    "$dest_dir"/ssh-add "$dest_dir"/sftp "$dest_dir"/scp

test "$("$dest_dir/ssh" -V 2>&1)" = "OpenSSH_${OPENSSH_VERSION}, without OpenSSL"
sh "$script_dir/build-record.sh" write ssh "$dest_dir" aarch64-apple-darwin
echo "macos client ready in $dest_dir"
