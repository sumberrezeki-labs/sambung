English | [Bahasa Indonesia](README.id.md)

# Sambung

**A PC connector for AI agents: profile the machine first, allowlist-locked access, everything audited.**

Sambung is a small program you install on a PC/laptop so a trusted AI
agent can work with that machine — in the right order: **profile first,
access later**. When first installed, Sambung analyses the machine and
issues an official *machine statement*: which roles the machine is fit
for, complete with the reasoning.

- **Role A — Render/Production Machine**: is this machine strong enough
  to render video / run AI models (GPU, VRAM, CPU, RAM, disk)?
- **Role B — File & Command Access**: may the agent read files (and, if
  the owner allows it, run commands) on this machine?

Written from scratch in **pure Python stdlib** — no dependencies, no
cloud, no telemetry. Apache-2.0 licensed.

## Why Sambung exists

PC connectors for AI agents have been appearing as closed third-party
binaries: download, run, hand over a token, and hope the contents are
safe. Sambung takes the opposite road:

| Aspect | Closed third-party connector | Sambung |
|---|---|---|
| Source code | Closed / not auditable | Fully open (this repo) |
| Entry point | Often a public tunnel (Funnel) | Private Tailscale network; binds 127.0.0.1 by default |
| Folder permission | Sometimes whole-disk mode | Folder allowlist; traversal & symlink escapes rejected |
| Command execution | Often on by default | **Off by default**; allow-patterns empty by default too |
| Trail | Unclear | Every request logged to `audit.jsonl`, including rejections |
| Machine capability | Assumed | **Analysed first** — an official statement per machine |

## How it works

```
Your PC/laptop                             Your AI agent
┌───────────────────────────────┐               ┌──────────────┐
│ sambung profil                │               │              │
│   → keterangan-mesin.json/md  │               │  GET /status │
│ sambung layani (127.0.0.1 /   │◄── Tailscale ─┤  GET /profil │
│   Tailscale address)          │   (private)   │  GET /berkas │
│   token + allowlist + audit   │               │  POST /perintah (off by default) │
└───────────────────────────────┘               └──────────────┘
```

(The CLI and its data files speak Indonesian; endpoint names above are
shown as-is.)

### 1. Profiler (`sambung profil`)

Collects OS + version, architecture, CPU model + physical/logical
cores, total RAM, GPU + VRAM (nvidia-smi → Windows CIM →
macOS system_profiler → Linux lspci), and free disk space. Then it
rates the machine:

- **Role A is STRONG (KUAT)** if GPU VRAM ≥ 8 GB. **LIMITED
  (TERBATAS)** if VRAM is 4–8 GB, or there is no adequate GPU but the
  CPU has ≥ 8 cores and RAM ≥ 16 GB (CPU rendering for Motion
  Canvas/ffmpeg only). Below that: **NOT FIT (TIDAK LAYAK)**.
- **Hard disk rule**: free disk < 40 GB downgrades the Role A verdict
  and raises an explicit warning — large video models (e.g. Wan 2.2 at
  ±34 GB) will not fit. This is a real lesson from a model download
  that failed on a 20 GB disk.
- **Role B** is basically always **FIT (LAYAK)**, with OS & shell
  notes attached.

Output: a terminal report + `keterangan-mesin.json` +
`keterangan-mesin.md`.

Example statement (from a small VM with no GPU — the verdict is
honest):

```
Sistem operasi  : Linux · Arsitektur: x86_64
CPU             : AMD EPYC 9D25 · Core: fisik 4 · logis 4
RAM total       : 7.75 GB · GPU: tidak terdeteksi · Disk bebas: 142 GB
Peran A — Mesin Render/Produksi: TIDAK LAYAK
Peran B — Akses File & Perintah: LAYAK
```

### 2. Connector agent (`sambung layani`)

A stdlib HTTP server with these endpoints:

| Endpoint | Purpose |
|---|---|
| `GET /status` | Version + machine role verdicts + command-switch state |
| `GET /profil` | Full machine statement (JSON) |
| `GET /berkas?path=...` | List a folder / read a text file — allowlisted paths only |
| `POST /perintah` | Run a command — only if the switch is on **and** an allow-pattern matches |

Every endpoint requires a token header: `X-Sambung-Token: <token>` or
`Authorization: Bearer <token>`. A missing/wrong token gets `401`.

## Security model

1. **Local bind by default.** The server only listens on 127.0.0.1.
   Cross-machine access goes through the machine's Tailscale address
   (a private encrypted network) — not Funnel, not a public port, not
   0.0.0.0 to the internet.
2. **Local token.** Created with `sambung token-baru`, stored in
   `token.txt` with 0600 file permissions where the OS supports it.
   Rotating the token takes effect on a running server immediately —
   the old token is revoked without a restart. No account, no central
   server, no credentials issued by anyone else.
3. **Absolute folder allowlist.** Paths are normalised with realpath;
   `..`, absolute paths outside the list, and symlinks escaping the
   list are rejected with `403`.
4. **Commands off by default.** `eksekusi_perintah: false` and
   `pola_perintah_izin: []` — turning on one without the other still
   rejects every command. Execution only turns on for the exact boolean
   `true`, and commands containing shell metacharacters (`; & | \` $ > <`)
   are rejected before pattern matching, so allow-patterns cannot be
   bypassed by chaining.
5. **Complete audit.** Every request (time, endpoint, path/command,
   result status) is appended to `audit.jsonl` — including 401/403
   rejections. If the audit log cannot be written, the sensitive
   endpoints (`/berkas`, `/perintah`) refuse to serve instead of
   running unaudited.
6. **Fail-closed config.** Wrong-typed values in `sambung.json` (for
   example `folder_boleh` as a string instead of a list) fall back to
   the safe defaults with a loud warning — never to a wider access.
7. **Read limits.** Text files are capped at 1 MB per request; binary
   files and non-regular files (FIFOs, devices) are not read. Request
   bodies are capped at 64 KiB and authentication happens before the
   body is read.

## Install

Requires Python ≥ 3.10. No other dependencies.

```bash
git clone https://github.com/sumberrezeki-labs/sambung.git
cd sambung
pip install .
```

### Windows

1. Install Python from python.org (tick "Add python.exe to PATH").
2. Install Tailscale (tailscale.com/download) and sign in with your
   account.
3. Open PowerShell in the project folder:

```powershell
pip install .
sambung profil          # read your machine statement
sambung token-baru      # save the token it shows you
```

4. Edit `%USERPROFILE%\.sambung\sambung.json`: fill `folder_boleh`
   with the folders the agent may access, e.g. `["D:\\Proyek"]`.
5. Run the agent on the machine's Tailscale address (see
   `tailscale ip -4`):

```powershell
sambung layani --host <your-tailscale-address>
```

### macOS / Linux

Same as above; the data directory is `~/.sambung/`. The Tailscale
address is shown by `tailscale ip -4`.

> Our supported path is a private Tailscale network between your
> machine and the agent's machine. **Do not** expose Sambung to the
> public internet (Funnel, port forwarding, or `--host 0.0.0.0` on an
> untrusted network).

## Data files (`~/.sambung/` or `$SAMBUNG_DIR`)

| File | Contents |
|---|---|
| `keterangan-mesin.json` / `.md` | Profiler result: specs + role verdicts |
| `sambung.json` | Config: `folder_boleh`, `eksekusi_perintah`, `pola_perintah_izin` |
| `token.txt` | Access token (0600) |
| `audit.jsonl` | Log of all requests |

## Honest limits (v0.1)

- AMD GPU VRAM readings on Windows via CIM can come back capped at
  ±4 GB — the real VRAM may be larger than reported.
- On Linux, AMD/Intel GPU VRAM is not read yet (`lspci` does not report
  it), so such cards are judged by CPU; NVIDIA cards are read via
  `nvidia-smi`.
- Apple Silicon uses unified memory with no separate VRAM; the Role A
  verdict for modern Macs can read lower than the machine's real
  capability.
- There is no interactive approval popup on the PC side for sensitive
  commands yet, and no agent-side command-line client yet.
- File access is read-only: there is no file upload/write through the
  agent yet.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

37 tests, all passing.

## Roadmap

- v0.2: more accurate AMD/Apple Silicon VRAM detection; a unified GPU
  profiler; an interactive approval mode on the PC side for sensitive
  commands.
- v0.3: a command-line client for the agent (calling /status, /berkas,
  /perintah from the agent's machine); scheduled token rotation.
- Later: render-role integration (a render job queue for Motion
  Canvas/ffmpeg on machines rated STRONG/LIMITED).

## License

Apache-2.0 — see [LICENSE](LICENSE).
