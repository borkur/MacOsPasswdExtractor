# pwchars

A small macOS command-line tool that prints selected characters from a password stored in your Keychain. It's handy for sites such as NatWest that ask for "the 4th, 7th and 15th character" of your password.

By default only the requested characters are printed. The full password is shown only if you pass `--all`.

## Requirements

- macOS
- Python 3 (no extra packages)

## Setup

The `security` command can only read your **login keychain**. Passwords saved by Safari or the Passwords app live in iCloud Keychain, which command-line tools can't access. Store a copy in the login keychain first.

Run this in a normal Terminal window. The password is prompted for, so it doesn't end up in your shell history:

```
security add-generic-password -U -a "$USER" -s NatWest -w
```

Type the password at both prompts (nothing is echoed). Use the same command to update it if you change your password.

> Run it in a real terminal. Some embedded shells give `security` no TTY, and it silently stores an empty password.

## Usage

```
./pwchars.py 4 7 15
```

```
Character 4: x
Character 7: x
Character 15: x
```

Positions start at 1, and exactly three are required.

To dump the whole entry as JSON instead (this prints the full password):

```
./pwchars.py --all
```

```json
{
  "title": "NatWest",
  "username": "your-username",
  "password": "...",
  "site": "NatWest"
}
```

`site` is the item's server field, falling back to its service name.

### Options

| Option | Description |
| --- | --- |
| `--service NAME` | Keychain item name to look up (default: `NatWest`). Matches the item's label or its service/server field. |
| `--all` | Print the whole entry (`title`, `username`, `password`, `site`) as JSON. No positions needed. **This prints the full password.** |
| `--list` | List the password items in your keychain as JSON (`type`, `label`, `service`, `account`). Passwords are never read. Use it to find the right name for `--service`. |
| `--lastpass` | Read from LastPass instead of the macOS Keychain. Works with the positions, `--all` and `--list`. See [LastPass](#lastpass). |
| `--debug` | Print each `security` lookup that is tried, with its exit code and error. The password is never printed. |

## LastPass

`--lastpass` uses the [LastPass CLI](https://github.com/lastpass/lastpass-cli) (`lpass`) instead of the Keychain.

```
brew install lastpass-cli
lpass login you@example.com
./pwchars.py 4 7 15 --lastpass --service NatWest
./pwchars.py --all --lastpass --service NatWest
./pwchars.py --list --lastpass
```

- `--service` is the LastPass item name (or its full path or id).
- With `--all`, `site` is the item's URL.
- `--list` prints `fullname`, `label`, `account` and `service` (URL) for each item. Passwords are not read.
- If several items match, the first is used and a warning is printed to stderr.
- You must be logged in to `lpass`; the script doesn't handle your master password.

## Troubleshooting

Run with `--debug` and check the exit codes:

- **Exit 44 on every lookup:** the item isn't in the login keychain. Follow the Setup steps above.
- **Out-of-range error, or blank characters:** the stored password is empty. Re-run the setup command with `-U`.
- **Other exit codes (e.g. 128):** access was denied or the keychain prompt was cancelled.

## Security notes

- The password is read from the Keychain at run time and never written to disk.
- The copy in your login keychain is protected by your login password, like any other keychain item.
- The characters are printed to your terminal, so they may remain in scrollback.
