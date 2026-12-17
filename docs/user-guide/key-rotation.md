# Rotate SSH login keys in two stages

This guide replaces the SSH login key of an account on one or more servers without locking Paratix or anyone else out. The old key stays authorized until the new key has logged in on its own. Two modules carry the procedure: [`ssh.authorizedKeys`](../../packages/paratix/llm-guide.md#sshauthorizedkeys) with `sameOptionsAs`, and [`ssh.verifyLogin`](../../packages/paratix/llm-guide.md#sshverifylogin).

## What you get and what you do not

- `ssh.verifyLogin` proves that the new key is installed, that the server accepts it for the account, and that the accepted key is the one you declared. It opens a separate connection that offers only the new private key, never the agent, a password or a certificate, with exactly one attempt. It never changes the target; a passed check reports `ok`.
- `sameOptionsAs` stops a new key from silently losing the restrictions (`from=`, `command=`, `restrict`, and so on) of the key it replaces.
- Paratix does not track the stage of a server. You choose the stage per target and must not apply the stage 1 playbook to a target that has already finished stage 2 (see [one stage per target](#apply-one-stage-per-target)).

## Prerequisites

- The private part of the new key is a file on the controller. Hardware-backed `sk-*` keys, keys that exist only in an agent, and keys whose `from=` option excludes the controller's address cannot be verified; they are out of scope.
- An encrypted key file needs its passphrase. Pass it as `passphrase` to `ssh.verifyLogin`, preferably as a handle from `secret.provider(...).deferred(reference)` rather than a string literal. The handle is resolved only when a login is due.
- Decide whether the key you rotate is also the key of the server definition (`ssh.privateKey`). That changes stage 2; see [switch the server definition](#switch-the-server-definition-to-the-new-key).

## Stage 1: add the new key and prove it

Declare the three steps in exactly this order:

```typescript
import { server } from "paratix"
import { secret, ssh } from "paratix/modules"

const oldKey = "ssh-ed25519 AAAA...old ops@example"
const newKey = "ssh-ed25519 AAAA...new ops@example"
const secrets = secret.provider("1password")
const options = { restrict: true, from: ["10.0.0.0/8"] }

export default server({
  name: "web-01",
  host: "203.0.113.10",
  ssh: { user: "root", ports: [22], privateKey: "~/.ssh/admin" },
  run: [
    // 1. Install the new key and require the same options as the old line on the host.
    ssh.authorizedKeys("ops", newKey, { options, sameOptionsAs: oldKey }),
    // 2. Log in with the new key alone.
    ssh.verifyLogin("ops", {
      publicKey: newKey,
      privateKey: "~/.ssh/ops_new",
      passphrase: secrets.deferred("op://Infrastructure/ops key/password"),
      replaces: oldKey,
    }),
    // 3. The existing declaration of the old key stays unchanged.
    ssh.authorizedKeys("ops", oldKey, { options }),
  ],
})
```

The order matters. With the new key first, the options guard reads the old line as it stands on the host, before a differently declared old line in your playbook could rewrite it. The guard compares the options (option names case-insensitive, values byte-exact, repeated options counted). Order is ignored, except when the line contains `restrict`: sshd applies it and the flags that re-enable a capability in order, so there the order must match too. If the options differ, are unreadable, or the old key appears with several option variants, check reports `needs-apply`, dry-run and apply fail before any write, and the message names only the option names. Pass `allowOptionChange: true` only when you deliberately change the restrictions; it also lifts the refusal for an unreadable option block and for several option variants. If the `sameOptionsAs` key is not in the file at all, the guard is inactive and the result detail says so.

`ssh.verifyLogin` also runs in a dry-run, because it only reads. If the new key is not installed yet, the dry-run reports it as `skipped` with `(dry-run: new key not installed yet)`; a real run fails with `new key is not installed in authorized_keys` if you forgot step 1.

Run this playbook against one pilot server first and check the result.

## Stage 2: remove the old key

When stage 1 has passed everywhere you want it, change the playbook for that target to:

```typescript
run: [
  // 1. Unchanged: the new key keeps its options guard.
  ssh.authorizedKeys("ops", newKey, { options, sameOptionsAs: oldKey }),
  // 2. Prove the new key again before removing anything.
  ssh.verifyLogin("ops", {
    publicKey: newKey,
    privateKey: "~/.ssh/ops_new",
    passphrase: secrets.deferred("op://Infrastructure/ops key/password"),
    replaces: oldKey,
  }),
  // 3. Remove the old key.
  ssh.authorizedKeys("ops", oldKey, { state: "absent" }),
  // 4. Prove that the new key still works.
  ssh.verifyLogin("ops", {
    publicKey: newKey,
    privateKey: "~/.ssh/ops_new",
    passphrase: secrets.deferred("op://Infrastructure/ops key/password"),
    replaces: oldKey,
  }),
],
```

Keep `sameOptionsAs` and `allowOptionChange` exactly as in stage 1 while stage 2 may still run; once the old key is absent, the guard is inactive. Rerunning stage 2 is safe: the old blob is already gone, both `ssh.authorizedKeys` steps report `ok`, both `ssh.verifyLogin` steps log in and report `ok`, and no duplicates appear.

After every target has finished stage 2, delete `sameOptionsAs` and the declaration of the old key from the playbook.

A failure before step 3 stops the run for that target before the old key is removed. A failure in step 4 means the new key stopped working after the removal: follow [the way back](#the-way-back).

## Apply one stage per target

Run stage 1 and stage 2 per target, for example with separate server definitions or a stage variable per host:

1. Run stage 1 on a pilot, then on the remaining targets.
2. Run stage 2 on the pilot, then on the remaining targets.

**Never apply the stage 1 playbook to a target that has already finished stage 2.** The declaration `ssh.authorizedKeys("ops", oldKey, ...)` of stage 1 installs the old key again. Paratix cannot detect this. The same applies to old checkouts, CI jobs that still hold the stage 1 playbook, and newly created guests provisioned from it. One run only ever touches one target, so a failure on one server leaves the others unchanged.

## Switch the server definition to the new key

If the rotated key is the key Paratix itself uses to manage the server (`ssh.privateKey`, or the key behind the agent identity), switch the server definition to the new key **before stage 2**:

```typescript
ssh: {
  user: "root",
  ports: [22],
  privateKey: "~/.ssh/ops_new",
  passphrase: secrets.deferred("op://Infrastructure/ops key/password"),
},
```

`ssh.passphrase` only works together with `ssh.privateKey`. A handle is resolved once per run, after the native binding check and before the first connect. An encrypted key without `passphrase` fails with `ENCRYPTED_KEY`; a wrong passphrase or a corrupted key file fails with `KEY_DECRYPT_FAILED`. Neither message contains the passphrase.

Never make a key with `command=` the key of the server definition: the forced command would run instead of Paratix's commands.

If the main connection logs in as the rotated account with the key being replaced, `ssh.verifyLogin` with `replaces` prints this warning on stderr:

```text
Warning: [ssh.verifyLogin: ops SHA256:new (replaces SHA256:old)] the main connection logs in as ops with the key being replaced (SHA256:old); switch the server definition to the new key before removing the old one
```

The warning appears only when the account and the raw key identity match. A main connection as another account, or through a certificate of the same key, is not affected by removing the line and gets no warning. An already open session stays logged in after the key is removed; the next reconnect, in this run or in the next, fails.

## The way back

If something fails after the old key was removed and Paratix can no longer log in:

1. Log in through the server console or another out-of-band access.
2. Add the old key back to the account's `authorized_keys`, or declare `ssh.authorizedKeys("ops", oldKey, { options })` again and run it.
3. Find the cause with the [troubleshooting entries](./troubleshooting.md#a-key-rotation-check-fails) before trying stage 2 again.

Keep the console or out-of-band access available until the last target has finished stage 2.

## Check your managed sources

Removing the old key from `authorized_keys` does not remove it from places that install it again. Before stage 2, check:

- bootstrap keys, for example the key `create-paratix` placed during server setup;
- images, snapshots and templates that contain the old key;
- restore and provisioning flows that copy an old `authorized_keys`;
- other playbooks, CI jobs and cloud-init data that declare the old key.

## Notes

- **fail2ban and sshguard:** one `ssh.verifyLogin` run makes at most one login attempt per execution, on one port. A passed result is remembered per connection and `authorized_keys` content, so a recipe's second check logs in again only after the file changed. A rejected login can still count towards a ban on a hardened host; allow the controller's address if bans matter.
- **`loginOnly: true`:** use it for accounts whose new key line carries `command=`, or whose account has `ForceCommand` or a restricted shell. The check then only logs in, compares the accepted key and closes, without running `id -un`. It cannot be combined with `sudo`. Without `loginOnly`, a `command=` on the new key line fails before the login; a `ForceCommand` from `sshd.match` is not detected and shows up as `wrong account`, after the forced command already ran.
- **`sudo: true`:** also runs a non-interactive sudo test, only for the account of the server definition (`ssh.user`). It uses the sudo password known in this run, otherwise `sudo -n true`.
- **Self-lockout warning:** see [switch the server definition](#switch-the-server-definition-to-the-new-key). It needs `replaces` to be set.
- **`rsync`:** `rsync.sync` runs OpenSSH, which cannot receive a passphrase, so it aborts before starting when `ssh.passphrase` is configured. Use an unencrypted deploy key for that server definition, or load the key into your SSH agent and remove both `privateKey` and `passphrase` from the SSH settings (with `privateKey` set, Paratix does not use the agent).
- **Short passphrases:** values of fewer than eight characters are not masked by the global secret sink. Paratix never writes the passphrase into its own messages in the first place.

## See also

- [Troubleshooting key rotation](./troubleshooting.md#a-key-rotation-check-fails)
- [Migration notes](./migration.md#key-rotation-and-key-passphrases)
- [`ssh.authorizedKeys` and `ssh.verifyLogin` reference](../../packages/paratix/llm-guide.md#ssh)
