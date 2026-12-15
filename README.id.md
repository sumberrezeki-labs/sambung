[English](README.md) | Bahasa Indonesia

# Sambung

**Konektor PC untuk agen AI: analisa dulu kemampuannya, akses terkunci daftar-putih, semua tercatat.**

Sambung adalah program kecil yang dipasang di PC/laptop agar agen AI tepercaya
bisa bekerja sama dengan mesin itu — dengan urutan yang benar: **profil dulu,
akses kemudian**. Saat pertama dipasang, Sambung menganalisa mesinnya dan
mengeluarkan *keterangan mesin* resmi: peran apa saja yang layak untuk mesin
tersebut, lengkap dengan alasannya.

- **Peran A — Mesin Render/Produksi**: apakah mesin ini cukup kuat untuk
  render video / menjalankan model AI (GPU, VRAM, CPU, RAM, disk)?
- **Peran B — Akses File & Perintah**: agen boleh membaca berkas (dan, bila
  pemilik mengizinkan, menjalankan perintah) di mesin ini.

Ditulis dari nol dengan **Python stdlib murni** — tanpa dependensi, tanpa
cloud, tanpa telemetri. Lisensi Apache-2.0.

## Kenapa Sambung ada

Konektor PC untuk agen AI belakangan bermunculan sebagai biner tertutup dari
pihak ketiga: unduh, jalankan, beri token, dan berharap isinya aman. Sambung
mengambil jalan sebaliknya:

| Aspek | Konektor tertutup pihak ketiga | Sambung |
|---|---|---|
| Kode sumber | Tertutup / tidak bisa diaudit | Terbuka penuh (repo ini) |
| Pintu masuk | Sering lewat tunnel publik (Funnel) | Jaringan privat Tailscale; bawaan hanya 127.0.0.1 |
| Izin folder | Kadang mode seluruh disk | Daftar-putih folder, traversal & symlink keluar ditolak |
| Eksekusi perintah | Sering hidup secara bawaan | **Mati secara bawaan**; pola izin pun kosong secara bawaan |
| Jejak | Tidak jelas | Setiap permintaan tercatat di `audit.jsonl`, termasuk yang ditolak |
| Kemampuan mesin | Diasumsikan | **Dianalisa dulu** — ada keterangan resmi per mesin |

## Cara kerja

```
PC/laptop Anda                                   Agen AI Anda
┌───────────────────────────────┐               ┌──────────────┐
│ sambung profil                │               │              │
│   → keterangan-mesin.json/md  │               │  GET /status │
│ sambung layani (127.0.0.1 /   │◄── Tailscale ─┤  GET /profil │
│   alamat Tailscale)           │   (privat)    │  GET /berkas │
│   token + allowlist + audit   │               │  POST /perintah (mati bawaan) │
└───────────────────────────────┘               └──────────────┘
```

### 1. Profiler (`sambung profil`)

Mengumpulkan OS + versi, arsitektur, model CPU + core fisik/logis, RAM total,
GPU + VRAM (nvidia-smi → CIM Windows → system_profiler macOS → lspci Linux),
dan ruang disk bebas. Lalu menilai:

- **Peran A KUAT** bila VRAM GPU ≥ 8 GB. **TERBATAS** bila VRAM 4–8 GB, atau
  tanpa GPU memadai tetapi CPU ≥ 8 core dan RAM ≥ 16 GB (render CPU untuk
  Motion Canvas/ffmpeg saja). Di bawah itu **TIDAK LAYAK**.
- **Syarat keras disk**: disk bebas < 40 GB menurunkan vonis Peran A dan
  memunculkan peringatan eksplisit — model video besar (mis. Wan 2.2 ±34 GB)
  tidak akan muat. Ini pelajaran nyata dari kegagalan unduhan model di disk
  20 GB yang pernah kami alami.
- **Peran B** pada dasarnya selalu **LAYAK**, disertai catatan OS & shell.

Keluaran: laporan terminal + `keterangan-mesin.json` + `keterangan-mesin.md`.

Contoh keterangan (dari VM kecil tanpa GPU — vonisnya jujur):

```
Sistem operasi  : Linux · Arsitektur: x86_64
CPU             : AMD EPYC 9D25 · Core: fisik 4 · logis 4
RAM total       : 7.75 GB · GPU: tidak terdeteksi · Disk bebas: 142 GB
Peran A — Mesin Render/Produksi: TIDAK LAYAK
Peran B — Akses File & Perintah: LAYAK
```

### 2. Agen konektor (`sambung layani`)

Server HTTP stdlib dengan endpoint:

| Endpoint | Fungsi |
|---|---|
| `GET /status` | Versi + vonis peran mesin + status saklar perintah |
| `GET /profil` | Keterangan mesin lengkap (JSON) |
| `GET /berkas?path=...` | Daftar isi folder / baca berkas teks — hanya di dalam allowlist |
| `POST /perintah` | Jalankan perintah — hanya bila saklar hidup **dan** cocok pola izin |

Semua endpoint wajib header token: `X-Sambung-Token: <token>` atau
`Authorization: Bearer <token>`. Token salah/tidak ada → `401`.

## Model keamanan

1. **Bind lokal secara bawaan.** Server hanya mendengarkan 127.0.0.1. Lintas
   mesin dilakukan lewat alamat Tailscale mesin (jaringan privat terenkripsi)
   — bukan Funnel, bukan port publik, bukan 0.0.0.0 ke internet.
2. **Token lokal.** Dibuat dengan `sambung token-baru`, disimpan di
   `token.txt` dengan izin berkas 0600 bila OS mendukung. Rotasi token
   berlaku seketika pada server yang sedang berjalan — token lama tercabut
   tanpa perlu restart. Tidak ada akun, tidak ada server pusat, tidak ada
   kredensial yang diterbitkan pihak lain.
3. **Allowlist folder absolut.** Path dinormalisasi dengan realpath;
   `..`, path absolut di luar daftar, dan symlink yang keluar daftar
   ditolak `403`.
4. **Perintah mati secara bawaan.** `eksekusi_perintah: false` dan
   `pola_perintah_izin: []` — menyalakan satu tanpa yang lain tetap menolak
   semua perintah. Eksekusi hanya hidup untuk boolean persis `true`, dan
   perintah bermetakarakter shell (`; & | \` $ > <`) ditolak sebelum
   pencocokan pola, sehingga pola izin tidak bisa dilompati dengan rantai
   perintah.
5. **Audit lengkap.** Setiap permintaan (waktu, endpoint, path/perintah,
   status hasil) ditambahkan ke `audit.jsonl` — termasuk penolakan 401/403.
   Bila log audit tidak bisa ditulis, endpoint sensitif (`/berkas`,
   `/perintah`) menolak melayani, bukan berjalan tanpa jejak.
6. **Konfigurasi gagal-tertutup.** Nilai salah tipe di `sambung.json`
   (misalnya `folder_boleh` berupa string, bukan list) kembali ke nilai
   aman bawaan dengan peringatan keras — tidak pernah membuka akses lebih
   lebar.
7. **Batas baca.** Berkas teks maksimal 1 MB per permintaan; berkas biner
   dan berkas non-reguler (FIFO, perangkat) tidak dibaca. Body permintaan
   maksimal 64 KiB dan autentikasi dilakukan sebelum body dibaca.

## Pemasangan

Butuh Python ≥ 3.10. Tidak ada dependensi lain.

```bash
git clone https://github.com/sumberrezeki-labs/sambung.git
cd sambung
pip install .
```

### Windows

1. Pasang Python dari python.org (centang "Add python.exe to PATH").
2. Pasang Tailscale (tailscale.com/download) dan masuk dengan akun Anda.
3. Buka PowerShell di folder proyek:

```powershell
pip install .
sambung profil          # baca keterangan mesin Anda
sambung token-baru      # simpan token yang ditampilkan
```

4. Edit `%USERPROFILE%\.sambung\sambung.json`: isi `folder_boleh` dengan
   folder yang boleh diakses agen, mis. `["D:\\Proyek"]`.
5. Jalankan agen pada alamat Tailscale mesin (lihat `tailscale ip -4`):

```powershell
sambung layani --host <alamat-tailscale-anda>
```

### macOS / Linux

Sama seperti di atas; direktori data di `~/.sambung/`. Alamat Tailscale
terlihat lewat `tailscale ip -4`.

> Jalur resmi kami adalah jaringan privat Tailscale antara mesin Anda dan
> mesin agen. **Jangan** membuka Sambung ke internet publik (Funnel, port
> forwarding, atau `--host 0.0.0.0` di jaringan tak tepercaya).

## Berkas data (`~/.sambung/` atau `$SAMBUNG_DIR`)

| Berkas | Isi |
|---|---|
| `keterangan-mesin.json` / `.md` | Hasil profiler: spesifikasi + vonis peran |
| `sambung.json` | Konfigurasi: `folder_boleh`, `eksekusi_perintah`, `pola_perintah_izin` |
| `token.txt` | Token akses (0600) |
| `audit.jsonl` | Log semua permintaan |

## Batas jujur (v0.1)

- Pembacaan VRAM GPU AMD di Windows lewat CIM bisa terbaca mentok di
  ±4 GB — VRAM asli mungkin lebih besar dari yang dilaporkan.
- Di Linux, VRAM GPU AMD/Intel belum dibaca (`lspci` tidak
  melaporkannya), sehingga kartu seperti itu dinilai dari CPU; kartu
  NVIDIA terbaca lewat `nvidia-smi`.
- Apple Silicon memakai memori terpadu (unified memory) tanpa VRAM
  terpisah; vonis Peran A untuk Mac modern bisa terbaca lebih rendah
  dari kemampuan sebenarnya.
- Belum ada popup persetujuan interaktif di sisi PC untuk perintah
  sensitif, dan belum ada klien baris perintah di sisi agen.
- Akses berkas bersifat baca-saja: belum ada unggah/tulis berkas lewat
  agen.

## Tes

```bash
python3 -m unittest discover -s tests -v
```

37 tes, semua lulus.

## Peta jalan

- v0.2: deteksi VRAM AMD/Apple Silicon yang lebih akurat; profiler GPU
  terpadu; mode persetujuan interaktif di sisi PC untuk perintah sensitif.
- v0.3: klien baris perintah untuk agen (memanggil /status, /berkas,
  /perintah dari mesin agen); rotasi token terjadwal.
- Selanjutnya: integrasi peran render (antrean tugas render Motion
  Canvas/ffmpeg untuk mesin yang vonisnya KUAT/TERBATAS).

## Lisensi

Apache-2.0 — lihat [LICENSE](LICENSE).
