# panzir

[Русская версия](README.ru.md)

A Linux encrypted-vault desktop application: manage named LUKS2 vaults (loopback file containers) through `udisks2` over D-Bus without custom privileged daemon code.

## Main Window

![Vault list: status, primary actions, and details](docs/assets/ui-redesign.png)

Each card displays the current lock state along with **Open** / **Close** actions. Expanding **Details** exposes the container path, linked SSH hosts, vault renaming, and entry removal. The creation form keeps persistent field labels and scroll-accessible action buttons. Newly created file vaults are owned by the creating user with mode `0700`, so files can be written immediately after creation. Errors stay attached to the affected vault until dismissed or retried. Sample entries are shown in the screenshot; removable USB media is not yet supported.

File vaults close automatically `180` minutes after opening by default. Each entry stores its own timeout in `~/.config/panzir/vaults.toml` as `auto_close_sec` (`10800` seconds = `180` minutes). An existing saved value takes precedence over the default; changing the timeout applies on the next opening.

## SSH Key Binding

A vault can be bound to SSH hosts directly from its card (host alias, hostname, user, optional port, and relative private-key path inside the vault, e.g. `ssh/id_ed25519`). After explicit user confirmation showing the exact line, `panzir` prepends an `Include` directive at the top of `~/.ssh/config` pointing to the generated snippet `~/.config/panzir/ssh-<label>.conf`.

Security contract:

- **Vault open** — `ssh <alias>` succeeds: the key resolves through the active symlink `~/panzir-<label>`, with `IdentitiesOnly yes`, `IdentityAgent none`, and `PreferredAuthentications publickey`. Keys are read directly from the mounted LUKS2 container; SSH agent fallback and password login are disabled for bound hosts.
- **Vault closed** — new connections fail authentication cleanly: the key path points to an unmounted target even if another key for the same host exists elsewhere. Keeping the `Include` line and snippet on close is intentional.

Verification via `ssh -G` enforces a single expected key path and policy. Any extra `IdentityFile` matching the host in another `~/.ssh/config` block is surfaced as a conflict because OpenSSH merges multiple `IdentityFile` directives even when `Include` comes first. Closing a vault blocks new authentications; already-established SSH sessions and `ControlMaster` sockets are not forcefully terminated.

`~/.ssh/config` is never modified silently: both initial insertion and repair ("move `Include` back to the top" if reordered manually) require explicit confirmation while preserving existing file contents and permissions.
