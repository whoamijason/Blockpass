<div align="center">


<img src="img/logo.png" alt="Blockpass" width="400" height="auto">

</div>

<h1 align="center">Blockpass</h1>


<p>
  <strong>Your private, secure, 100% local password manager for any Linux distribution.</strong><br>
  Store passwords, 2FA codes, usernames, websites, and notes directly from your terminal—no cloud, no subscriptions, and no third-party dependencies.
</p>

---

<h2 align="center">What is Blockpass?</h2>

**Blockpass** is a password vault that runs directly in your terminal with a clean, warm interface (in amber, orange, and yellow tones) built for effortless keyboard navigation.

Every time you open it, it asks for your **username** and **master password**. All of your data stays strictly on your machine inside a single encrypted file, and you can move your passwords to another computer using the built-in encrypted export and import workflow.

### What You Can Do with Blockpass

- **Save passwords with optional metadata**: only the password is required; optionally add a title, username or email, website, tags, favorite flag, and notes.
- **Generate strong passwords instantly**: create complex random passwords or memorable passphrases with a live visual strength meter.
- **2FA codes (two-factor authentication)**: store your two-factor keys (Base32 secret or `otpauth://...` URI) and view the 6- or 8-digit code updating live.
- **Automatic password history**: whenever you change an account's password, Blockpass automatically saves the previous one in that entry's history so you never lose it by accident.
- **Export and import across machines**: generate an encrypted copy (`.bpe`) of all your data. When importing it into another vault or computer, Blockpass requires the **login credentials associated with the exported data** and lets you choose how to handle duplicates.
- **Configurable self-destruct**: set a maximum number of failed login attempts; if someone exceeds that limit, Blockpass permanently deletes the vault and all of its automatic local backups.
- **Automatic local backups and credential rotation**: creates automatic encrypted snapshots before destructive or bulk changes (such as deleting or importing) and lets you change your username or master password whenever needed.

---

<h2 align="center">How Secure Are Your Passwords?</h2>

Blockpass is designed so your data remains protected even if someone manages to copy your vault file.

| Layer of Protection | How It Protects Your Data |
| :--- | :--- |
| **100% local and offline** | Blockpass has no servers, no cloud accounts, and no network connections. Your passwords never leave your computer. |
| **Full encryption (no visible clues)** | Not just passwords are encrypted: titles, usernames, websites, notes, tags, and 2FA secrets are all encrypted too. Anyone opening the file sees only unreadable ciphertext. |
| **Brute-force protection (`Argon2id`)** | Your username and master password are bound together to derive the vault key using an algorithm built to resist massive GPU and specialized-hardware attacks. |
| **Tamper detection (`XChaCha20-Poly1305`)** | Authenticated encryption verifies the integrity of the entire file. If someone alters even a single bit of the file, or enters the wrong username or password, access is rejected without revealing what failed. |
| **No backdoors or bypasses** | There is no "check screen" that can be skipped: without the exact username and password, the decryption key literally does not exist and the data cannot be read. |
| **Runtime protection** | Passwords stay masked on screen (`•••••`), sensitive memory is wiped on lock or exit, OS core dumps are blocked, and vault files are saved with private permissions (readable only by your user). |
| **Auto clipboard clearing & auto-lock** | When you copy a password, Blockpass automatically clears the clipboard after a few seconds (without wiping anything else you copied afterwards) and locks the vault after a period of inactivity. |
| **Attempt-limit self-destruct (BLKP v2 + Guardian)** | Attempt tracking is never stored in a plaintext `.attempts` file. In standalone mode, attempts are enforced via a one-way **BLAKE3 hash-chain ratchet** embedded inside `vault.bpv` (impossible to edit back to `0`), serialized with `flock` and written *before* decryption (Fail-Closed). Installing the isolated **`blockpassd` Guardian daemon** (`sudo make install-system`) moves the counter and a 256-bit split-key pepper into `/var/lib/blockpass` (`0700 _blockpass:_blockpass`), making it inaccessible to local users and cryptographically destroying every copy/backup of `vault.bpv` if the limit is reached across login, export, import, credential rotation, or policy changes. |

> **Important — Security Best Practices:**
> - **There is no "Forgot password" option**: by design, nobody (not even the program itself) can recover your data if you forget your username or master password.
> - **Make periodic `.bpe` exports** and store them somewhere safe (such as a USB drive), especially if you enable self-destruct.
> - No local password manager can protect you if your machine is already compromised by spyware (such as a keylogger) or if an attacker has full `root` control while you type your password.

---

<h2 align="center">Quick Install (Prebuilt Static Binary — No Rust or Compilation Needed)</h2>

Every [GitHub Release](https://github.com/whoamijason/Blockpass/releases) provides 100% static `x86_64-unknown-linux-musl` binaries compiled publicly via GitHub Actions along with `SHA256SUMS.txt`.

### Option 1 — Run Immediately (Standalone BLKP v2 Ratchet, No `sudo`)

```bash
curl -fLO https://github.com/whoamijason/Blockpass/releases/latest/download/blockpass-linux-x86_64
curl -fLO https://github.com/whoamijason/Blockpass/releases/latest/download/SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt
chmod +x blockpass-linux-x86_64
./blockpass-linux-x86_64
```

*(Optional: move it to your `PATH` with `install -Dm755 blockpass-linux-x86_64 ~/.local/bin/blockpass`.)*

### Option 2 — System Install with Isolated `blockpassd` Guardian Daemon (No Rust Required)

Download the release tarball (`blockpass-vX.Y.Z-linux-x86_64.tar.gz`) from [Releases](https://github.com/whoamijason/Blockpass/releases) and run:

```bash
tar -xzf blockpass-vX.Y.Z-linux-x86_64.tar.gz
cd blockpass-vX.Y.Z-linux-x86_64
sudo ./install-prebuilt.sh --system
```

---

<h2 align="center">Build from Source (Dependencies by Linux Distribution)</h2>

Blockpass compiles into a single self-contained executable (compatible with any Linux distribution). You only need basic tools to **compile** it and, optionally (recommended), a small utility to **copy to the clipboard**.

### 1. Basic Build Tools and Clipboard Utility by Distribution

Choose the commands for your system:

#### Arch Linux / Manjaro / EndeavourOS
```bash
# Build tools
sudo pacman -S --needed git base-devel make

# Clipboard (pick the one matching your desktop)
sudo pacman -S --needed wl-clipboard   # If using Wayland (Hyprland, Sway, GNOME/KDE Wayland)
sudo pacman -S --needed xclip          # If using X11 (bspwm, i3, XFCE, GNOME/KDE X11)
```

#### Ubuntu / Debian / Linux Mint / Pop!_OS
```bash
# Build tools
sudo apt update && sudo apt install -y git build-essential make curl

# Clipboard (pick according to your desktop)
sudo apt install -y wl-clipboard       # Wayland
sudo apt install -y xclip              # X11
```

#### Fedora / RHEL / Rocky / AlmaLinux
```bash
# Build tools
sudo dnf install -y git gcc make curl

# Clipboard (pick according to your desktop)
sudo dnf install -y wl-clipboard       # Wayland
sudo dnf install -y xclip              # X11
```

#### openSUSE (Tumbleweed / Leap)
```bash
# Build tools
sudo zypper install -y git gcc make curl

# Clipboard (pick according to your desktop)
sudo zypper install -y wl-clipboard    # Wayland
sudo zypper install -y xclip           # X11
```

#### Alpine Linux
```bash
# Build tools
sudo apk add git build-base make curl

# Clipboard (optional)
sudo apk add wl-clipboard              # Wayland
sudo apk add xclip                     # X11
```

#### Void Linux
```bash
# Build tools
sudo xbps-install -S git base-devel make curl

# Clipboard (pick according to your desktop)
sudo xbps-install -S wl-clipboard      # Wayland
sudo xbps-install -S xclip             # X11
```

> **Using SSH, `tmux`, or a headless console?** You don't need `wl-clipboard` or `xclip`. Blockpass can copy through modern terminals' built-in OSC 52 support, or temporarily reveal the password on screen by pressing `v`.

### 2. Install Rust (Same on All Distributions)

If you don't have Rust installed yet, run this once:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustup default stable
```

*(Optional, recommended to build a 100% portable static binary across Linux distros)*:
```bash
rustup target add x86_64-unknown-linux-musl
```

---

<h2 align="center">Step-by-Step Installation</h2>

### Step 1: Clone the Repository

```bash
git clone https://github.com/whoamijason/Blockpass.git
cd Blockpass
```

*(If you already have the `Blockpass` folder locally, simply enter it with `cd Blockpass`.)*

### Step 2: Build and Install the `blockpass` Command

#### Option A — Install for Your User (Recommended, No `sudo`)

```bash
make build
```

This builds the optimized executable and automatically installs the `blockpass` command at `~/.local/bin/blockpass`.

- If your terminal was already open, refresh your shell's command cache:
  - In **Zsh**: run `rehash`
  - In **Bash**: run `hash -r`
- If typing `blockpass` says *"command not found"*, add `~/.local/bin` to your shell profile (`~/.zshrc` for Zsh or `~/.bashrc` for Bash):
  ```bash
  echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
  # (If you use Bash, replace ~/.zshrc with ~/.bashrc)
  ```

#### Option B — Install System-Wide with Isolated Guardian Daemon (Recommended for Maximum Security)

```bash
sudo make install-system
```

Installs both `/usr/local/bin/blockpass` and the privilege-separated `/usr/local/bin/blockpassd` systemd service running as dedicated user `_blockpass` with private storage in `/var/lib/blockpass` (`0700 _blockpass:_blockpass`). Local users receive `Permission denied` when attempting to inspect or modify the attempt counter, and reaching the attempt limit crypto-shreds the 256-bit Guardian pepper so even pre-attack copies of `vault.bpv` become permanently undecryptable.

#### Option C — Install Only the `blockpass` Binary Globally (No Daemon)

```bash
sudo make install-global
```

Installs `/usr/local/bin/blockpass` without `blockpassd` (uses the standalone BLKP v2 embedded BLAKE3 hash-chain ratchet).

### Update or Uninstall

```bash
# Update after pulling a new version
git pull && make build

# Uninstall the user-local command
make uninstall

# If you installed system-wide (blockpass + blockpassd)
sudo make uninstall-system
```

---

<h2 align="center">How to Use Blockpass</h2>

### 1. Launch the Program

From any terminal, run:

```bash
blockpass
```

You can also pass optional flags as needed:

| Command | Description |
| :--- | :--- |
| `blockpass` | Opens your default vault (`~/.local/share/blockpass/vault.bpv`). |
| `blockpass --vault ~/work.bpv` | Creates or opens a separate vault at the specified path. |
| `blockpass --theme dark` | Sets the visual theme (`auto`, `dark`, or `light`). |
| `blockpass --ascii` | Uses basic ASCII characters only (ideal for TTYs without Unicode fonts). |
| `blockpass --standalone` | Creates a new vault using only the embedded BLKP v2 ratchet without binding to `blockpassd`. |
| `NO_COLOR=1 blockpass` | Launches Blockpass in monochrome mode without colors. |

---

### 2. First Launch: Create Your Vault

The first time you run `blockpass`, you'll see the new-vault setup screen:

1. **Username**: enter the username you will use to sign in. It is never stored in plaintext inside the file; it is bound directly into your encryption key.
2. **Master password**: pick a strong password or passphrase of at least 8 characters (a live strength meter is displayed; press `Ctrl+R` if you want to toggle visibility).
3. **Confirm master password**: type it again to prevent typos.
4. **Self-destruct (max failed attempts)**: enter `0` to disable it, or a number between `3` and `100` (for example, `5`). If someone fails to log in that many times, the entire vault and all automatic local backups are irreversibly deleted.
5. Press **`Enter`** to create your encrypted vault.

On subsequent launches, Blockpass will prompt directly for your **username** and **master password** to unlock it.

---

### 3. Save, Search, and Copy Passwords

Once inside your vault, you'll see your credentials list on the left and the selected entry's details on the right (on narrow terminals, one pane is shown at a time: `Enter` opens details and `Esc` returns to the list).

- **Save a new password (`n`)**:
  - Only **Password** is required.
  - Optionally add **Title**, **Username / email**, **Website / URL**, **Tags** (comma-separated, e.g. `work, bank`), **2FA TOTP secret**, mark as **Favorite** (`Space`), and write **Notes**.
  - Press **`Ctrl+G`** inside the form to open the **Password Generator** and fill the password field automatically with a strong generated password.
  - Press **`Ctrl+S`** to save.
- **Quick search (`/`)**: type any part of the title, username, website, or notes. To filter by tag, type `#tag` (for example, `#work`). Press `Esc` to clear the search.
- **Copy fields**: select an entry and press **`c`** to copy the password, **`u`** for the username, **`w`** for the website, or **`t`** for the live 2FA code.
- **Reveal password on screen (`v`)**: toggles visibility of the selected entry's password (automatically hides again when switching entries).
- **View password history (`h`)**: inspect, reveal, or copy previous passwords automatically saved whenever you edit an entry.

---

### 4. Add 2FA Codes (Two-Factor Authentication)

When creating (`n`) or editing (`e`) a credential, in the **2FA TOTP** field you can paste either:
- The Base32 secret key provided by the service (for example, `JBSWY3DPEHPK3PXP`), or
- The full `otpauth://totp/...` URI.

Blockpass validates the format live and, once saved, displays the current 6- or 8-digit code alongside a countdown bar in the details pane. Press **`t`** to copy the code to the clipboard.

---

### 5. Export and Import Your Passwords

#### Export All Data (`x`)
1. Press **`x`** from the main workspace.
2. Choose the destination path and filename (for example, `~/blockpass-backup.bpe`).
3. Confirm your current master password and press **`Enter`**.

The resulting `.bpe` file is **fully encrypted** and authenticated using your current login credentials.

#### Import Saved Data (`i`)
1. Open the vault where you want to receive the passwords and press **`i`**.
2. Enter the path to the `.bpe` file you want to import.
3. Enter the **username** and **login password associated with the exported data** and press **`Enter`**.
4. Blockpass authenticates the file and shows a summary of how many entries are new and how many are potential duplicates.
5. Use `←`/`→` or `Space` to choose how to handle duplicates (**Skip duplicates**, **Keep both**, or **Overwrite existing**) and press **`Enter`** to finish.

---

### 6. Settings, Credential Rotation, and Backups (`s`)

Press **`s`** to open the settings panel and switch between its 3 tabs using `Ctrl+1`, `Ctrl+2`, and `Ctrl+3`:

- **Security (`Ctrl+1`)**: update the self-destruct failed-attempt limit (`0` = disabled or `3..100`; changing the limit requires confirming your master password), inactivity auto-lock minutes, automatic clipboard clear timeout in seconds, and visual theme (`Amber Auto`, `Amber Dark`, or `Amber Light`).
- **Credentials (`Ctrl+2`)**: change your username or master password; Blockpass automatically re-encrypts the entire vault.
- **Backups (`Ctrl+3`)**: view the latest 3 automatic local encrypted backups, create a manual one with **`b`**, or restore a selected backup by pressing **`Enter`**.

---

<h2 align="center">Quick Keyboard Shortcuts Reference</h2>

| Key | Action |
| :--- | :--- |
| `↑` / `↓` or `j` / `k` | Navigate the list or scroll the details pane |
| `Tab` / `Enter` | Switch between list and details (opens details on narrow screens) |
| `/` | Search by title, username, website, notes, or `#tag` |
| `f` / `*` | Filter favorites only / toggle favorite |
| `n` / `e` / `d` | New credential / Edit selected / Delete |
| `c` / `u` / `w` / `t` | Copy password / username / website / 2FA code |
| `v` | Temporarily show or hide the password |
| `h` | Open previous password history |
| `g` | Open the password generator (`Ctrl+G` inside the entry form) |
| `x` / `i` | Export encrypted file (`.bpe`) / Import `.bpe` |
| `s` | Open settings, credential rotation, and local backups |
| `L` | Lock the vault immediately (wipes keys from memory) |
| `?` | Open help, security diagnostics, and alert log |
| `q` or `Ctrl+C` | Quit safely |

---

<h2 align="center">FAQ & Troubleshooting</h2>

**I type `blockpass` and the terminal says "command not found"**
- Run `make build` inside the project directory.
- If your terminal was already open, run `rehash` (in Zsh) or `hash -r` (in Bash).
- If it still isn't found, make sure `~/.local/bin` is in your `PATH`, or install globally with `sudo make install-global`.

**Where are my passwords stored?**
- By default at `~/.local/share/blockpass/vault.bpv` (with automatic encrypted backups in `~/.local/share/blockpass/backups/`).
- All files are created with private permissions so other users on the machine cannot read them.

**Copying a password doesn't paste into another application**
- Make sure you have `wl-clipboard` (on Wayland) or `xclip` (on X11) installed per the dependencies section above. In the meantime, you can always press `v` to reveal the password on screen.

**Can I move my Blockpass binary to another Linux distro without recompiling?**
- Yes. If you installed the `x86_64-unknown-linux-musl` target before running `make build`, the executable produced at `target/x86_64-unknown-linux-musl/release/blockpass` is completely standalone and runs directly on any 64-bit Linux distribution.
