# syntax=docker/dockerfile:1.18@sha256:dabfc0969b935b2080555ace70ee69a5261af8a8f1b4df97b9e7fbcf6722eddf
#
# Run test/e2e-git.sh on the Linux bytes as an unprivileged user inside a build step (BuildKit
# runs the step natively for the chosen --platform). Inputs are the built client and server
# directories and the git-build prefix, the parent of the bin directory that
# scripts/fetch-git-build.sh prints:
#   docker buildx build --platform linux/arm64 -f test/linux-e2e.Dockerfile \
#     --build-arg SSH_DIR=dist/ssh/aarch64-unknown-linux-musl/bin --build-arg OXISH_DIR=dist/oxish/aarch64-unknown-linux-musl/bin \
#     --build-arg GIT_DIR=<that prefix relative to the repository> .
FROM oci.17166969.xyz/fleet/alpine@sha256:2d75a80170d9754876d0afe00242df944d95f78d69098c39b1651fcb5aa789c4

ARG SSH_DIR
ARG OXISH_DIR
ARG GIT_DIR
RUN adduser -D -h /home/tester tester && mkdir /w && chown tester /w
COPY --chown=tester ${SSH_DIR} /w/in/ssh
COPY --chown=tester ${OXISH_DIR} /w/in/oxish
COPY --chown=tester ${GIT_DIR} /w/in/git
COPY --chown=tester test/e2e-git.sh /w/test/e2e-git.sh
USER tester
WORKDIR /w
RUN SSH_BIN_DIR=/w/in/ssh OXISH_BIN_DIR=/w/in/oxish GIT_BUILD_DIR=/w/in/git/bin sh test/e2e-git.sh
