# OpenSSH targets of the key exchange (KEX) profiles of the
# @paratix/ssh-native integration suite.
#
# KexAlgorithms is a global sshd option that `Match LocalPort` cannot select,
# so every KEX profile runs as its own container with exactly one sshd.
# test/integration/lib/kex-target.mjs builds each stage with `--target`, one
# after the other, and starts one container per profile; the profile name is
# the container's argument and start.sh installs its configuration.
#
# The images hold no per-run key material: the build context is this
# directory. kex-target.mjs copies the per-run host key and authorized_keys
# into each created container with `docker cp` before it starts; start.sh
# fixes their ownership and modes for StrictModes, validates the
# configuration with `sshd -t` and only then runs sshd.
#
# Both base images are pinned to their multi-arch index digest (CI runs amd64
# and arm64); the tags stay for readability and update tooling.

# OpenSSH 9.6p1 (Ubuntu 24.04): knows only the `@openssh.com` SNTRUP name and
# no ML-KEM.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS ubuntu

RUN apt-get update \
  && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server \
  && rm -rf /var/lib/apt/lists/* \
  && mkdir -p /run/sshd /etc/ssh/ssh-native-it /etc/ssh/ssh-native-it-kex \
  && rm -f /etc/ssh/ssh_host_*

# `*` instead of useradd's locked `!`: with UsePAM no, sshd refuses every
# login of an account whose password field marks it as locked.
RUN useradd --create-home --shell /bin/bash paratix \
  && usermod --password '*' paratix \
  && mkdir /home/paratix/.ssh \
  && chown paratix:paratix /home/paratix/.ssh \
  && chmod 0700 /home/paratix/.ssh

COPY common.conf /etc/ssh/ssh-native-it-kex-common.conf
COPY profiles/sntrup-openssh.conf /etc/ssh/ssh-native-it-kex/
COPY start.sh /usr/local/bin/ssh-native-it-kex-start
RUN chmod 0755 /usr/local/bin/ssh-native-it-kex-start

EXPOSE 22

ENTRYPOINT ["/usr/local/bin/ssh-native-it-kex-start"]

# OpenSSH >= 9.9 (Debian trixie): the registered SNTRUP name without suffix
# and ML-KEM exist only from OpenSSH 9.9 on.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS trixie

RUN apt-get update \
  && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server \
  && rm -rf /var/lib/apt/lists/* \
  && mkdir -p /run/sshd /etc/ssh/ssh-native-it /etc/ssh/ssh-native-it-kex \
  && rm -f /etc/ssh/ssh_host_*

# `*` instead of useradd's locked `!`: with UsePAM no, sshd refuses every
# login of an account whose password field marks it as locked.
RUN useradd --create-home --shell /bin/bash paratix \
  && usermod --password '*' paratix \
  && mkdir /home/paratix/.ssh \
  && chown paratix:paratix /home/paratix/.ssh \
  && chmod 0700 /home/paratix/.ssh

COPY common.conf /etc/ssh/ssh-native-it-kex-common.conf
COPY profiles/sntrup-rfc.conf profiles/hybrid-all.conf profiles/classical.conf /etc/ssh/ssh-native-it-kex/
COPY start.sh /usr/local/bin/ssh-native-it-kex-start
RUN chmod 0755 /usr/local/bin/ssh-native-it-kex-start

EXPOSE 22

ENTRYPOINT ["/usr/local/bin/ssh-native-it-kex-start"]
