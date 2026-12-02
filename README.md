# WiFiSplit

**Route only the websites you choose through Wi‑Fi — everything else keeps using your other connection.**

A tiny Windows tray app (one 45 KB `.exe`, no dependencies, no installer framework). You add website names like `tiktok.com` or `youtube.com`, connect a second network, and WiFiSplit sends just those websites through Wi‑Fi while the rest of your traffic — every other site, every app, every port — stays on your other connection (Ethernet, USB tethering, dongle, …).

```
                       ┌──> Wi‑Fi        →  youtube.com, instagram.com, tiktok.com, ...   (what you picked)
 your PC ── traffic ───┤
                       └──> other link   →  everything else
```

## Why would I want this?

Real setups where a per-website split is exactly what you need:

- **A data bundle / add-on pack on a hotspot.** Many mobile carriers sell bundles that include "unlimited YouTube + Instagram + Facebook + WhatsApp" — but general internet on that hotspot is blocked or counts against your balance. Put your other connection (USB tethering, a dongle, a wired line) in charge of everything, and let the bundle's Wi‑Fi carry exactly the sites it covers. Nothing else ever touches it.
- **Metered vs. unmetered.** Keep heavy downloads and games on the cheap link, send specific sites over the fast link.
- **A work or campus network** that only reaches some internal sites — route those sites to it and keep the rest on your personal connection.

## Requirements

- Windows 10 or 11 (works on x64 and ARM64 via emulation; uses only what Windows already ships)
- Two network connections on **different networks** (e.g. Wi‑Fi + Ethernet, Wi‑Fi + USB tethering). If both are the same router there is nothing to split.
- One admin approval at install time (changing routes needs it). After that it starts silently at every logon.

## Install

**Option A — build it yourself (no tools needed):** the C# compiler that ships with Windows builds it.

```
build.bat          → creates WiFiSplit.exe (app) and WiFiSplitTest.exe (diagnostics)
install.cmd        → run as administrator (right-click → Run as administrator)
```

**Option B — grab a prebuilt copy** from the [Releases](../../releases) page, unzip, then run `install.cmd` as administrator.

What the installer does: copies the app to `C:\ProgramData\WiFiSplit`, registers a silent start-at-logon task, and makes sure Windows does not prefer Wi‑Fi over your other connection. It prints everything it does into `C:\ProgramData\WiFiSplit-install-log.txt`.

## Using it

The tray icon is the app: **green = splitting on, grey = off**.

- **Left-click** — switch on/off. Off removes all split routes instantly.
- **Right-click → Add a website…** — type `tiktok.com`, or just `tiktok` (`.com` is added for you). Sub-domains are included automatically: adding `youtube.com` also covers `music.youtube.com`, `studio.youtube.com` and the video CDN behind it.
- **Recently visited tab** — WiFiSplit sees every site this PC has looked up lately. If a site loads its pictures or video from other domains, one click adds them too. You never deal with IP addresses.
- **Settings tab** — pick the Wi‑Fi adapter if you have several, toggle "Start with Windows", and fix the case where Windows still prefers Wi‑Fi for general traffic.
- **What's on Wi‑Fi right now** — the live list of addresses currently being routed, so you can always verify what's happening.

Your choices survive reboots and app updates: the last ON/OFF state is restored at startup.

## How it works (the short version)

Every 0.7 s WiFiSplit scans the Windows DNS cache (~0.4 ms of CPU, measured), matches names against your list, and adds a host route (`/32`, `/128`) through the Wi‑Fi gateway for each matching address. More-specific routes always beat the default route, so Windows sends exactly those destinations over Wi‑Fi and everything else over the other link. If Wi‑Fi has no IPv6, IPv6 attempts for those sites are neatly black-holed so programs fall back to IPv4 — which the split handles. Routes are removed when you turn the app off, when Wi‑Fi drops, and at exit; leftovers from a crashed run are cleaned at startup.

No third-party software, no drivers, no virtual adapters — it's plain Windows routing. All settings live in `C:\ProgramData\WiFiSplit` (or `%LOCALAPPDATA%\WiFiSplit` when run without install). Nothing is sent anywhere.

## Honest limitations

- **The first contact with a brand-new server can take the other link for about a second** until the address is seen and routed. Connections that are already open keep their path. This is the nature of DNS-based splitting — in practice it's invisible.
- **Browser "Secure DNS" (DNS-over-HTTPS) hides names from Windows**, so WiFiSplit can't see them. Turn it off in your browser (Chrome: Settings → Privacy → Security; Edge similar), or the split will only work for apps using the system resolver.
- Routing is per-destination-address. It cannot split by port or by app — use a proper firewall or a proxy tool for that.
- If your other connection is offline, everything (including your chosen sites) uses Wi‑Fi — WiFiSplit warns about this in its status line.

## Uninstall

Run `uninstall.cmd` as administrator — it stops the app, removes the startup task, restores Wi‑Fi's connection priority, cleans up any split routes and deletes all files.

## Building from source

`build.bat` compiles both executables with `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` (C# 5, which is why the source avoids newer syntax). `WiFiSplitTest.exe` is a console diagnostics tool: run it with no arguments for a status report, `--soak 15000` for a memory-leak soak test, or (as administrator) `--routetest --blackholetest` to verify route handling.

## License

MIT — see [LICENSE](LICENSE).
