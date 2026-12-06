# syntax=docker/dockerfile:1.18@sha256:dabfc0969b935b2080555ace70ee69a5261af8a8f1b4df97b9e7fbcf6722eddf
#
# Images for test/e2e-interactive.sh. The script stages a small build context (ish/ish from
# scripts/fetch-ish.sh, oxish/ with the server binaries, client/ with the client under test,
# interactive-driver.py) and derives the TMUX_*, LIBEVENT_* and NCURSES_* build arguments from
# tmux.lock.json:
#   tmux-build        static tmux and tput from the pinned source tarballs
#   server-oxish      the login-mode server under test plus ish, tmux, tput, terminfo
#   server-standin    STAND-IN: Alpine's OpenSSH sshd instead of oxish-server, same account and tools
#   client            the client under test and the PTY driver (owned CPython from the owned-tools image)
#
# tmux comes from source because no static, checksummed tmux binary is published: BuildKit fetches the
# upstream release tarballs and verifies each SHA-256 (the same way the OpenSSH Dockerfile does), the
# toolchain packages are pinned to exact Alpine versions, and the result links libevent and ncurses
# statically, so the server image needs no tmux or ncurses package. tput and a terminfo database come
# from the same ncurses build.

FROM oci.17166969.xyz/fleet/alpine@sha256:2d75a80170d9754876d0afe00242df944d95f78d69098c39b1651fcb5aa789c4 AS tmux-build
ADD --checksum=sha256:720a05ea4b6dbac75d19bb8fd9540e5083a429f0023aeb2bb08f19f97a1eb8dd https://mirror.17166969.xyz/current/alpine/keys/stuff-078fd572.rsa.pub /etc/apk/keys/stuff-078fd572.rsa.pub

RUN apk add --no-cache --repository=https://mirror.17166969.xyz/current/alpine/v3.24/main --repository=https://mirror.17166969.xyz/current/alpine/v3.24/community \
        binutils=2.45.1-r1 \
        gcc=15.2.0-r5 \
        make=4.4.1-r4 \
        musl-dev=1.2.6-r3 \
        linux-headers=7.0.0-r1 \
        pkgconf=2.5.1-r0 \
        byacc=20260126-r0

ARG TMUX_URL
ARG TMUX_SHA256
ARG LIBEVENT_URL
ARG LIBEVENT_SHA256
ARG NCURSES_URL
ARG NCURSES_SHA256
RUN test -n "$TMUX_URL" && test -n "$TMUX_SHA256" && test -n "$LIBEVENT_URL" \
    && test -n "$LIBEVENT_SHA256" && test -n "$NCURSES_URL" && test -n "$NCURSES_SHA256"

ADD --checksum=sha256:${NCURSES_SHA256} ${NCURSES_URL} /src/ncurses.tar.gz
ADD --checksum=sha256:${LIBEVENT_SHA256} ${LIBEVENT_URL} /src/libevent.tar.gz
ADD --checksum=sha256:${TMUX_SHA256} ${TMUX_URL} /src/tmux.tar.gz

WORKDIR /src
RUN set -eux; \
    mkdir ncurses libevent tmux; \
    tar -xzf ncurses.tar.gz -C ncurses --strip-components=1; \
    tar -xzf libevent.tar.gz -C libevent --strip-components=1; \
    tar -xzf tmux.tar.gz -C tmux --strip-components=1

ENV PKG_CONFIG_PATH=/opt/deps/lib/pkgconfig
RUN set -eux; cd ncurses; \
    ./configure --prefix=/opt/deps --without-shared --with-normal --without-debug --without-ada \
        --without-cxx --without-cxx-binding --without-manpages --without-tests --enable-widec \
        --enable-pc-files --with-pkg-config-libdir=/opt/deps/lib/pkgconfig --disable-stripping \
        --with-terminfo-dirs=/usr/share/terminfo --with-default-terminfo-dir=/usr/share/terminfo; \
    make -j"$(getconf _NPROCESSORS_ONLN)"; \
    make install
RUN set -eux; cd libevent; \
    ./configure --prefix=/opt/deps --disable-shared --enable-static --disable-openssl \
        --disable-samples --disable-libevent-regress; \
    make -j"$(getconf _NPROCESSORS_ONLN)"; \
    make install
RUN set -eux; cd tmux; \
    PKG_CONFIG='pkg-config --static' ./configure --prefix=/opt/tmux --enable-static; \
    make -j"$(getconf _NPROCESSORS_ONLN)"; \
    strip tmux; \
    mkdir -p /out/usr/local/bin; \
    cp tmux /out/usr/local/bin/tmux; \
    cp /opt/deps/bin/tput /out/usr/local/bin/tput; \
    strip /out/usr/local/bin/tput; \
    mkdir -p /out/usr/share; \
    cp -a /usr/share/terminfo /out/usr/share/terminfo; \
    ! readelf -l /out/usr/local/bin/tmux | grep -q INTERP; \
    ! readelf -l /out/usr/local/bin/tput | grep -q INTERP; \
    /out/usr/local/bin/tmux -V

FROM oci.17166969.xyz/fleet/alpine@sha256:2d75a80170d9754876d0afe00242df944d95f78d69098c39b1651fcb5aa789c4 AS server-base

COPY --from=tmux-build /out/ /
COPY ish/ish /usr/local/bin/ish
# One account whose login shell is ish; the password field is "*" (not "!") so sshd accepts keys.
RUN set -eux; \
    echo /usr/local/bin/ish >> /etc/shells; \
    ln -s /usr/local/bin/tmux /usr/bin/tmux; \
    ln -s /usr/local/bin/tput /usr/bin/tput; \
    adduser -D -s /usr/local/bin/ish -h /home/work work; \
    sed -i 's/^work:!/work:*/' /etc/shadow; \
    printf 'set -g mouse on\nset -g focus-events on\nset -g status-interval 1\n' > /home/work/.tmux.conf; \
    chown work /home/work/.tmux.conf; \
    mkdir -p /srv/e2e

FROM server-base AS server-standin
ADD --checksum=sha256:720a05ea4b6dbac75d19bb8fd9540e5083a429f0023aeb2bb08f19f97a1eb8dd https://mirror.17166969.xyz/current/alpine/keys/stuff-078fd572.rsa.pub /etc/apk/keys/stuff-078fd572.rsa.pub
# STAND-IN only: remove together with the standin mode of test/e2e-interactive.sh.
RUN apk add --no-cache --repository=https://mirror.17166969.xyz/current/alpine/v3.24/main --repository=https://mirror.17166969.xyz/current/alpine/v3.24/community openssh-server=10.3_p1-r2
CMD ["/bin/sh", "/srv/e2e/entry.sh"]

FROM server-base AS server-oxish
COPY oxish/ /usr/local/bin/
CMD ["/bin/sh", "/srv/e2e/entry.sh"]

FROM oci.17166969.xyz/fleet/alpine@sha256:2d75a80170d9754876d0afe00242df944d95f78d69098c39b1651fcb5aa789c4 AS client
COPY --from=oci.17166969.xyz/owned-tools@sha256:17b15658eaa48a259182d74f7b3cef5269a3f706f88a29ac07ce511db32ede1e /opt/laputa/cpython /opt/laputa/cpython
ENV PATH=/opt/laputa/cpython/bin:$PATH
COPY client/ /opt/client/
COPY interactive-driver.py /opt/driver/interactive-driver.py
WORKDIR /opt/driver
