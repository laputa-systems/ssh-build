FROM oci.17166969.xyz/fleet/alpine@sha256:2d75a80170d9754876d0afe00242df944d95f78d69098c39b1651fcb5aa789c4
COPY --from=oci.17166969.xyz/owned-tools@sha256:eec462469e1c37ed397ef3aab7a8e4fbcff940729e31b948ff7efdcc89118ba2 /opt/laputa /opt/laputa
ENV PATH=$PATH:/opt/laputa/bin
ADD --checksum=sha256:720a05ea4b6dbac75d19bb8fd9540e5083a429f0023aeb2bb08f19f97a1eb8dd https://mirror.17166969.xyz/current/alpine/keys/stuff-078fd572.rsa.pub /etc/apk/keys/stuff-078fd572.rsa.pub
RUN apk add --no-cache --repository=https://mirror.17166969.xyz/current/alpine/v3.24/main --repository=https://mirror.17166969.xyz/current/alpine/v3.24/community openssh-server tmux=3.7c-r0 && adduser -D -s /bin/sh xinfra && passwd -u xinfra
COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
