# syntax=docker/dockerfile:1.18@sha256:dabfc0969b935b2080555ace70ee69a5261af8a8f1b4df97b9e7fbcf6722eddf

FROM oci.17166969.xyz/fleet/alpine@sha256:2d75a80170d9754876d0afe00242df944d95f78d69098c39b1651fcb5aa789c4 AS build
ADD --checksum=sha256:720a05ea4b6dbac75d19bb8fd9540e5083a429f0023aeb2bb08f19f97a1eb8dd https://mirror.17166969.xyz/current/alpine/keys/stuff-078fd572.rsa.pub /etc/apk/keys/stuff-078fd572.rsa.pub

COPY --from=oci.17166969.xyz/owned-tools@sha256:cd325e1e2ad50b6361cab193506fd569072ed7d5cdf0709fb941b918c639efcf /opt/laputa /opt/laputa
ENV PATH=$PATH:/opt/laputa/bin

RUN apk add --no-cache --repository=https://mirror.17166969.xyz/current/alpine/v3.24/main --repository=https://mirror.17166969.xyz/current/alpine/v3.24/community \
        binutils=2.45.1-r1 \
        libgcc=15.2.0-r5 \
        make=4.4.1-r4 \
        patch=2.8.1-r0 \
        musl-dev=1.2.6-r3 \
        linux-headers=7.0.0-r1 \
        zlib-dev=1.4-r0 \
        zlib-static=1.4-r0 \
        file=5.47-r2

# libgcc supplies the -lgcc_s runtime and its symlink; the owned clang drives C compilation.
RUN ln -s libgcc_s.so.1 /usr/lib/libgcc_s.so \
    && ln -s /opt/laputa/bin/clang /usr/local/bin/cc

RUN case "$(apk --print-arch)" in \
        aarch64|x86_64) ;; \
        *) echo "unsupported Alpine architecture: $(apk --print-arch)" >&2; exit 1 ;; \
    esac

WORKDIR /src

ARG OPENSSH_VERSION
ARG OPENSSH_SHA256
RUN test -n "$OPENSSH_VERSION" && test -n "$OPENSSH_SHA256"

# BuildKit fetches the official portable release archive. Its SHA-256 keeps
# the source immutable without putting a downloader or CA bundle in the image.
ADD --checksum=sha256:${OPENSSH_SHA256} \
    --unpack=true \
    https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VERSION}.tar.gz /src/

WORKDIR /src/openssh-${OPENSSH_VERSION}

COPY patches/openssh/0001-owned-help-footer.patch /tmp/owned-help-footer.patch
RUN patch -p1 < /tmp/owned-help-footer.patch

# The fleet CPU floor for the build architecture; -g -O2 is autoconf's default.
RUN set -eux; \
    case "$(uname -m)" in \
        x86_64) cpu_cflags='-march=x86-64-v3 -madx -maes -mpclmul' ;; \
        aarch64) cpu_cflags='-march=armv8-a+crypto' ;; \
        *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    CFLAGS="-g -O2 $cpu_cflags" ./configure --without-openssl --with-ldflags="-static-pie" --disable-strip; \
    make -j"$(getconf _NPROCESSORS_ONLN)" SSH_PROGRAM=ssh ssh ssh-keygen ssh-agent ssh-add sftp scp; \
    ./ssh -V 2>&1; \
    strip ssh ssh-keygen ssh-agent ssh-add sftp scp; \
    mkdir /out; \
    cp -a ssh ssh-keygen ssh-agent ssh-add sftp scp /out/; \
    for b in ssh ssh-keygen ssh-agent ssh-add sftp scp; do \
        test -x "/out/$b"; \
    done

COPY scripts/qualify-binaries.sh /tmp/qualify-binaries.sh

RUN sh /tmp/qualify-binaries.sh /out \
    && rm /tmp/qualify-binaries.sh

FROM scratch AS artifacts

COPY --from=build /out/ /
