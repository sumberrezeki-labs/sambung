# AGENTS.md — Konteks Proyek Sambung

File konteks pendek untuk agen AI yang bekerja di repo ini (padanan CLAUDE.md).
Baca berkas ini sebelum mengubah apa pun.

## Ringkas

- **Sambung** v0.1.0 — konektor PC untuk agen AI. Python **stdlib murni** (tanpa dependensi), Python ≥3.10, lisensi Apache-2.0.
- Dua peran: (A) Profiler — nilai kemampuan mesin untuk render/produksi; (B) Agen aman — akses berkas & perintah terkunci daftar-putih lewat jaringan privat.

## Berkas kunci

- `sambung/profil.py` — pindai OS/CPU/RAM/GPU+VRAM/disk + vonis Peran A/B.
- `sambung/agen.py` — server agen: bind localhost, token lokal (izin 0600), folder allowlist, log audit `audit.jsonl`.
- `sambung/cli.py` — perintah: `profil`, `layani`, `token-baru`.
- `tests/test_sambung.py` + `tests/test_perbaikan_audit.py` — 37 tes unittest (stdlib); server agen diuji sungguhan di localhost port acak.

## Keputusan desain (jangan diubah tanpa persetujuan pemilik)

- Eksekusi perintah **MATI secara bawaan**; hanya aktif bila pemilik menyalakan eksplisit.
- Akses jaringan hanya lewat Tailscale privat — **tanpa Funnel/paparan publik**.
- Tidak ada dependensi pihak ketiga: stdlib saja.

## Perintah penting

```bash
python3 -m unittest discover -s tests -v   # semua tes harus hijau
ruff check sambung tests && ruff format --check sambung tests
```

## Standar

- Ikuti skill `standar-kode`: PEP 8 + ruff, tes hijau sebelum–sesudah, tanpa perubahan perilaku saat merapikan.
- CI GitHub Actions menjalankan ruff + unittest pada setiap push/PR.
