# Valkyrie installation guide

For end users. Installing Valkyrie is exactly like installing any commercial
security app — no Python, Git, pip, or terminal required.

## Requirements

- Windows 10 or 11 (64-bit)
- Administrator rights for the one-time install (you'll get a single UAC prompt)

## Install

1. Download **`ValkyrieSetup.exe`**.
2. Double-click it.
3. Click **Yes** on the Windows security (UAC) prompt.
4. **Next → Install → Finish.**

That's it. Protection starts immediately and starts again automatically every
time you turn on your PC — before you even sign in.

## What you'll see afterwards

- A **Valkyrie shield** icon in your system tray (bottom-right, near the clock).
  Click it for the dashboard, status, and to pause/restart protection.
- **Valkyrie** in the Start menu.
- **Valkyrie** in **Settings → Apps → Installed apps**, like any normal program.

## Everyday use

You don't have to do anything — Valkyrie runs in the background. When you want to
look:

- **Tray icon → Open Dashboard** — live view of what's being blocked.
- **Tray icon → Status** — a quick summary.
- **Tray icon → Restart / Stop Protection** — control protection.

### Command line (optional)

A `ValkyrieCLI.exe` (`valkyrie`) tool is installed for power users:

```
valkyrie status         how protection and the service are doing
valkyrie scan <domain>  check a website's reputation
valkyrie doctor         self-check the installation
valkyrie logs           recent activity
valkyrie update --check see if a new version is available
```

## Updating

Valkyrie updates itself in the background from its secure, signed update channel —
no reinstalling. You can also check manually with `valkyrie update --check`.
Updates are cryptographically verified before they're applied, and a failed
update automatically rolls back to the version you were on.

## Uninstall

**Settings → Apps → Installed apps → Valkyrie → Uninstall**, or use *Uninstall
Valkyrie* in the Start menu. This removes the program and stops the background
service. Your logs and quarantine history are kept in case you reinstall; a
clean machine is left behind otherwise.

## If something goes wrong

- Open the tray menu and choose **Restart Protection**.
- Or run `valkyrie doctor` — it checks the install and tells you what's wrong.
- Valkyrie's background service is set to restart itself automatically if it ever
  crashes, so protection is self-healing.

## Privacy & networking note

Valkyrie filters DNS and network traffic to block trackers and threats. If you
ever need your networking to return to stock (e.g. for troubleshooting),
uninstalling fully restores it. During normal use, browsing works exactly as
before — pages load the same, your apps work the same.
