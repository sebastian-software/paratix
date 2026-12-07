#!/bin/sh
# Start command of a KEX profile container (see Dockerfile). Its argument
# names the profile; that profile's configuration becomes the sshd_config.
# The per-run host key and authorized_keys were copied in with `docker cp`
# before the start; fix their ownership and modes for StrictModes, validate
# the configuration and run sshd in the foreground.
set -eu

profile=${1:?usage: ssh-native-it-kex-start <profile>}
case "$profile" in
  *[!a-z0-9-]* | '') echo "invalid KEX profile name: $profile" >&2; exit 64 ;;
esac
config=/etc/ssh/ssh-native-it-kex/$profile.conf
if [ ! -f "$config" ]; then
  echo "unknown KEX profile in this image: $profile" >&2
  exit 64
fi
cp "$config" /etc/ssh/sshd_config

keys=/etc/ssh/ssh-native-it
authorized=/home/paratix/.ssh/authorized_keys

chown root:root "$keys/host_ed25519"
chmod 0600 "$keys/host_ed25519"
chown paratix:paratix "$authorized"
chmod 0600 "$authorized"

/usr/sbin/sshd -t
exec /usr/sbin/sshd -D -e
