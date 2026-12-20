# Stark Onboard

**Set up new staff and remove leavers everywhere — with one command.**

```
$ stark-onboard join --first Ada --last Lovelace --email ada@example.com --role staff

Microsoft 365
  ✓ create ada@example.com                 account created; the password must be changed at first sign-in
  ✓ assign licence SPB                     licence assigned
  ✓ add to group staff@example.com         added

Google Workspace
  ✓ create ada@example.com                 account created; the password must be changed at first sign-in
  ✓ add to group staff@example.com         added

Mac
  ✓ create standard account ada            standard account created
  ✓ require a new password at first login  password must be changed at first login

Temporary passwords (shown once; give them to the person and they must change them at first sign-in):
  Microsoft 365 password for ada@example.com: ••••••••••••••••
  …
Done.
```

```
$ stark-onboard leave --email ada@example.com
Remove all access for ada@example.com? [y/N] y

Microsoft 365
  ✓ block sign-in                          sign-in blocked
  ✓ sign out everywhere                    all sessions and refresh tokens revoked
  ✓ remove from groups                     removed from 3 group(s)
  ✓ remove licences                        1 licence(s) freed
Google Workspace
  ✓ suspend account                        suspended, moved to /Leavers
  ✓ sign out everywhere                    signed out of all devices and browsers
  ✓ remove from groups                     removed from 2 group(s)
Mac
  ✓ disable account ada                    account disabled; files kept
Done.
```

The two jobs IT forgets steps in: someone starts and needs accounts, licences and groups in three places; someone leaves and must lose access **everywhere**, right away. Stark Onboard does both from a list you write once.

- **Microsoft 365 / Entra ID** (Microsoft Graph), **Google Workspace** (Admin SDK) and **Mac** accounts (on the Mac it runs on).
- **Roles** decide what people get: licences, groups, organisational unit, standard or admin Mac account.
- **`--dry-run`** shows exactly what would happen, without changing anything.
- **Safe to run again.** Steps that are already done are skipped, so after fixing a failure you just rerun the same command.
- **A log** of every join and leave: who, when, by whom and each step. Passwords are never logged.
- **Guard rails.** It never removes the Mac account that is running it or logged in on the screen, and `leave` asks before it acts.

Made by [Stark Mechanical Kernel (StarkMK)](https://starkmk.com). Free and open source under the Apache License 2.0; see [Credit and licence](#credit-and-licence).

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-onboard/main/install.sh | sh
```

macOS and Linux. On **Windows**, download the `.zip` from the [releases page](https://github.com/starkmechanicalkernel/stark-onboard/releases). The Microsoft and Google parts work on every system; the Mac part only on macOS.

## Set up

```sh
stark-onboard init      # writes onboard.toml
```

Fill in `onboard.toml`. Its comments walk you through each service:

**Microsoft 365.** In the Entra admin center, go to **App registrations → New registration**. Under **API permissions → Application**, add `User.ReadWrite.All`, `Group.ReadWrite.All` and `Organization.Read.All`, then click **Grant admin consent**. Create a client secret and put it in an environment variable, never in the file:

```sh
export ONBOARD_MS_SECRET='…'
```

**Google Workspace.** Create a service account and a JSON key in the Google Cloud console. Then, in the Admin console, go to **Security → API controls → Domain-wide delegation** and add the service account's client ID with the scopes `https://www.googleapis.com/auth/admin.directory.user` and `https://www.googleapis.com/auth/admin.directory.group`. Set `admin_email` to a Workspace admin.

**Mac.** Nothing to set up. Run the tool with `sudo` on the Mac. To cover many Macs, run it on each one or push it through your MDM.

**Roles:**

```toml
[roles.staff]
microsoft_licenses = ["SPB"]              # licence names or SKU ids
microsoft_groups = ["staff@example.com"]  # group addresses or object ids
google_org_unit = "/Staff"
google_groups = ["staff@example.com"]
mac_admin = false
```

Then test every connection:

```sh
stark-onboard check
```

## Use

| Command | What it does |
|---|---|
| `stark-onboard join --first Ada --last Lovelace --email ada@example.com --role staff` | Set someone up everywhere |
| `stark-onboard leave --email ada@example.com` | Remove their access everywhere |
| `… --dry-run` | Show the plan, change nothing |
| `… --only microsoft,google` | Only some services |
| `… --username ada` | Mac account name (default: the part of the email before @) |
| `stark-onboard log` | What was done, by whom and when |

**What `leave` does:**

| Service | Steps |
|---|---|
| Microsoft 365 | Block sign-in · revoke all sessions and refresh tokens · remove from groups (dynamic groups are left to their rules) · free the licences |
| Google Workspace | Suspend · sign out of all devices · remove from groups · optionally move to a "Leavers" organisational unit |
| Mac | Disable the account (default), delete it but keep the files, or delete it with its files: your choice under `[leavers]` |

Mailboxes and files are not deleted in Microsoft or Google. That is a separate decision (retention, handover), and suspended or disabled accounts keep the data until you choose.

## Security notes

- The tool runs with powerful admin rights in your Microsoft and Google tenants. Keep the client secret and the Google key file readable only by you, and rotate them if a machine is lost.
- Temporary passwords are random (16 characters), shown once, and must be changed at first sign-in. They are never written to the log.
- On a Mac, `sysadminctl` takes the temporary password as an argument, so other admins on the same Mac could briefly see it in the process list. It must be changed at first login.
- The log is stored in your user data folder (`~/Library/Application Support/stark-onboard/log.jsonl` on macOS), readable only by you.

## Credit and licence

Stark Onboard is free and open source under the **[Apache License 2.0](LICENSE)**.
Copyright © 2026 Stark Mechanical Kernel (StarkMK).

You may use it, change it and ship it, also commercially. In return, **you must credit StarkMK**: keep the [`NOTICE`](NOTICE) file and the copyright lines with every copy you share, changed or not, and say so in files you change (Apache License 2.0, section 4). If you build it into your own product, we ask you to show "Stark Onboard by StarkMK — https://starkmk.com" in its about or credits screen.

Questions, bugs and ideas: open an issue on [GitHub](https://github.com/starkmechanicalkernel/stark-onboard/issues) or write through [starkmk.com/contact](https://starkmk.com/contact/).
