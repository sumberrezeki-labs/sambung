"""Profiler kemampuan mesin untuk Sambung.

Mengumpulkan spesifikasi mesin (OS, CPU, RAM, GPU, disk) lalu menilai peran
apa saja yang layak dijalankan mesin ini:

- Peran A — Mesin Render/Produksi
- Peran B — Akses File & Perintah

Semua deteksi bersifat "usaha terbaik": bila satu nilai tidak terbaca, hasilnya
``None`` plus catatan — tidak pernah crash. Hanya memakai Python stdlib.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone

from . import __version__

# Di bawah angka ini, model video AI besar tidak muat dengan aman.
# (Pelajaran nyata: unduhan model Wan 2.2 ±34 GB gagal di disk 20 GB.)
BATAS_DISK_AMAN_GB = 40.0

PERINGATAN_DISK = (
    "Disk bebas di bawah 40 GB: model video besar (mis. Wan 2.2 ±34 GB) "
    "tidak muat — pelajaran dari kegagalan disk Kaggle kami."
)


# ---------------------------------------------------------------------------
# Utilitas kecil
# ---------------------------------------------------------------------------


def _jalankan(perintah, timeout=12):
    """Jalankan perintah sistem, kembalikan stdout atau None bila gagal."""
    try:
        hasil = subprocess.run(
            perintah, check=False, capture_output=True, text=True, timeout=timeout
        )
        if hasil.returncode == 0 and hasil.stdout.strip():
            return hasil.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _ke_gb(jumlah_byte):
    if jumlah_byte is None:
        return None
    return round(jumlah_byte / (1024**3), 2)


# ---------------------------------------------------------------------------
# Pengumpulan spesifikasi
# ---------------------------------------------------------------------------


def _model_cpu(sistem):
    if sistem == "Windows":
        return os.environ.get("PROCESSOR_IDENTIFIER") or platform.processor()
    if sistem == "Linux":
        try:
            with open("/proc/cpuinfo", encoding="utf-8", errors="ignore") as f:
                for baris in f:
                    if baris.lower().startswith("model name"):
                        return baris.split(":", 1)[1].strip()
        except OSError:
            pass
        return platform.processor() or None
    if sistem == "Darwin":
        return (
            _jalankan(["sysctl", "-n", "machdep.cpu.brand_string"])
            or platform.processor()
        )
    return platform.processor() or None


def _core_fisik(sistem):
    if sistem == "Linux":
        pasangan = set()
        fisik, inti = None, None
        try:
            with open("/proc/cpuinfo", encoding="utf-8", errors="ignore") as f:
                for baris in f:
                    kunci, _, nilai = baris.partition(":")
                    kunci, nilai = kunci.strip().lower(), nilai.strip()
                    if kunci == "physical id":
                        fisik = nilai
                    elif kunci == "core id":
                        inti = nilai
                    elif kunci == "" and fisik is not None:
                        pasangan.add((fisik, inti))
                        fisik, inti = None, None
            if fisik is not None:
                pasangan.add((fisik, inti))
        except OSError:
            return None
        return len(pasangan) or None
    if sistem == "Darwin":
        keluar = _jalankan(["sysctl", "-n", "hw.physicalcpu"])
        return int(keluar) if keluar and keluar.isdigit() else None
    if sistem == "Windows":
        keluar = _jalankan(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-CimInstance Win32_Processor | Measure-Object -Property NumberOfCores -Sum).Sum",
            ]
        )
        return int(keluar) if keluar and keluar.isdigit() else None
    return None


def _ram_gb(sistem):
    if sistem == "Linux":
        try:
            with open("/proc/meminfo", encoding="utf-8", errors="ignore") as f:
                for baris in f:
                    if baris.startswith("MemTotal:"):
                        kb = int(re.search(r"(\d+)", baris).group(1))
                        return round(kb / (1024**2), 2)
        except (OSError, AttributeError):
            pass
        return None
    if sistem == "Darwin":
        keluar = _jalankan(["sysctl", "-n", "hw.memsize"])
        return _ke_gb(int(keluar)) if keluar and keluar.isdigit() else None
    if sistem == "Windows":
        try:
            import ctypes

            class STATUS_MEMORI(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            status = STATUS_MEMORI()
            status.dwLength = ctypes.sizeof(STATUS_MEMORI)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return _ke_gb(status.ullTotalPhys)
        except Exception:  # noqa: BLE001 — probe best-effort: gagal berarti RAM tak terbaca
            return None
    return None


def _gpu_nvidia():
    keluar = _jalankan(
        ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"]
    )
    if not keluar:
        return []
    daftar = []
    for baris in keluar.splitlines():
        bagian = [b.strip() for b in baris.split(",")]
        if len(bagian) >= 2:
            try:
                vram = round(int(bagian[1]) / 1024, 2)
            except ValueError:
                vram = None
            daftar.append({"nama": bagian[0], "vram_gb": vram, "sumber": "nvidia-smi"})
    return daftar


def _gpu_windows():
    keluar = _jalankan(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            (
                "Get-CimInstance Win32_VideoController | "
                'ForEach-Object { "$($_.Name)|$($_.AdapterRAM)" }'
            ),
        ]
    )
    if not keluar:
        return []
    daftar = []
    for baris in keluar.splitlines():
        nama, _, ram = baris.partition("|")
        nama = nama.strip()
        if not nama:
            continue
        try:
            vram = _ke_gb(int(ram.strip()))
            catatan = None
            if vram is not None and vram >= 3.99:
                catatan = "AdapterRAM dari CIM bisa mentok di ±4 GB; VRAM asli mungkin lebih besar."
        except ValueError:
            vram, catatan = None, "VRAM tidak terbaca dari CIM."
        entri = {"nama": nama, "vram_gb": vram, "sumber": "Win32_VideoController"}
        if catatan:
            entri["catatan"] = catatan
        daftar.append(entri)
    return daftar


def _gpu_macos():
    keluar = _jalankan(["system_profiler", "SPDisplaysDataType", "-json"], timeout=20)
    if not keluar:
        return []
    try:
        data = json.loads(keluar)
    except json.JSONDecodeError:
        return []
    daftar = []
    for item in data.get("SPDisplaysDataType", []):
        if not isinstance(item, dict):
            continue
        nama = item.get("sppci_model") or item.get("_name") or "GPU"
        vram_teks = item.get("spdisplays_vram") or item.get("sppci_vram")
        vram = None
        catatan = None
        if vram_teks:
            cocok = re.search(r"(?<![\d.])(\d+(?:\.\d+)?)\s*(GB|MB)", str(vram_teks))
            if cocok:
                try:
                    angka = float(cocok.group(1))
                except ValueError:
                    angka = None
                if angka is not None:
                    vram = angka if cocok.group(2) == "GB" else round(angka / 1024, 2)
        else:
            catatan = "VRAM khusus tidak dilaporkan (kemungkinan memori terpadu Apple Silicon)."
        entri = {"nama": nama, "vram_gb": vram, "sumber": "system_profiler"}
        if catatan:
            entri["catatan"] = catatan
        daftar.append(entri)
    return daftar


def _gpu_linux():
    keluar = _jalankan(["lspci"])
    if not keluar:
        return []
    daftar = []
    for baris in keluar.splitlines():
        if re.search(
            r"(VGA compatible controller|3D controller|Display controller)", baris
        ):
            nama = baris.split(":", 2)[-1].strip()
            daftar.append(
                {
                    "nama": nama,
                    "vram_gb": None,
                    "sumber": "lspci",
                    "catatan": "VRAM tidak terbaca dari lspci; Sambung belum membaca VRAM GPU AMD/Intel di Linux (NVIDIA terbaca lewat nvidia-smi).",
                }
            )
    return daftar


def _daftar_gpu(sistem):
    nvidia = _gpu_nvidia()
    if nvidia:
        return nvidia
    if sistem == "Windows":
        return _gpu_windows()
    if sistem == "Darwin":
        return _gpu_macos()
    if sistem == "Linux":
        return _gpu_linux()
    return []


def kumpulkan_spesifikasi(drive_kerja=None):
    """Kumpulkan spesifikasi mentah mesin ini ke dalam dict."""
    sistem = platform.system()
    drive = drive_kerja or os.path.expanduser("~")
    try:
        pemakaian = shutil.disk_usage(drive)
        disk_total, disk_bebas = _ke_gb(pemakaian.total), _ke_gb(pemakaian.free)
    except OSError:
        disk_total = disk_bebas = None

    return {
        "sistem_operasi": sistem,
        "versi_os": platform.version(),
        "rilis_os": platform.release(),
        "arsitektur": platform.machine(),
        "nama_host": platform.node() or None,
        "cpu_model": _model_cpu(sistem),
        "cpu_fisik": _core_fisik(sistem),
        "cpu_logis": os.cpu_count(),
        "ram_gb": _ram_gb(sistem),
        "gpu": _daftar_gpu(sistem),
        "drive_kerja": drive,
        "disk_total_gb": disk_total,
        "disk_bebas_gb": disk_bebas,
    }


# ---------------------------------------------------------------------------
# Penilaian peran
# ---------------------------------------------------------------------------


def nilai_peran(spesifikasi):
    """Nilai kelayakan dua peran dari spesifikasi mentah.

    Mengembalikan dict {"A": {...}, "B": {...}} — tiap peran berisi
    ``vonis`` dan daftar ``alasan``. Fungsi murni: mudah diuji.
    """
    gpu_list = spesifikasi.get("gpu") or []
    vram_terbaik = None
    nama_gpu_terbaik = None
    for gpu in gpu_list:
        v = gpu.get("vram_gb")
        if v is not None and (vram_terbaik is None or v > vram_terbaik):
            vram_terbaik, nama_gpu_terbaik = v, gpu.get("nama")

    core = spesifikasi.get("cpu_logis") or 0
    ram = spesifikasi.get("ram_gb") or 0
    disk_bebas = spesifikasi.get("disk_bebas_gb")

    # --- Peran A: Mesin Render/Produksi ---
    alasan_a = []
    if vram_terbaik is not None and vram_terbaik >= 8:
        vonis_a = "KUAT"
        alasan_a.append(
            f"GPU {nama_gpu_terbaik} dengan VRAM {vram_terbaik} GB (>= 8 GB): "
            "cukup untuk model video AI modern dan render berat."
        )
    elif vram_terbaik is not None and vram_terbaik >= 4:
        vonis_a = "TERBATAS"
        alasan_a.append(
            f"GPU {nama_gpu_terbaik} dengan VRAM {vram_terbaik} GB (4-8 GB): "
            "bisa untuk model kecil/menengah, bukan model video besar."
        )
    elif core >= 8 and ram >= 16:
        vonis_a = "TERBATAS"
        if gpu_list and vram_terbaik is None:
            alasan_a.append(
                "GPU terdeteksi tetapi VRAM tidak terbaca; vonis bertumpu pada CPU."
            )
        elif gpu_list:
            alasan_a.append(
                f"VRAM GPU hanya {vram_terbaik} GB (< 4 GB): tidak dipakai untuk vonis GPU."
            )
        else:
            alasan_a.append("Tidak ada GPU terdeteksi.")
        alasan_a.append(
            f"CPU {core} core logis dan RAM {ram} GB: render CPU layak untuk "
            "Motion Canvas/ffmpeg saja, bukan model video AI."
        )
    else:
        vonis_a = "TIDAK LAYAK"
        if not gpu_list:
            alasan_a.append("Tidak ada GPU terdeteksi.")
        elif vram_terbaik is not None:
            alasan_a.append(f"VRAM GPU hanya {vram_terbaik} GB (< 4 GB).")
        else:
            alasan_a.append("VRAM GPU tidak terbaca.")
        alasan_a.append(
            f"CPU {core} core logis dan RAM {ram} GB di bawah syarat render CPU "
            "(perlu >= 8 core dan >= 16 GB)."
        )

    # Syarat keras: ruang disk.
    if disk_bebas is not None and disk_bebas < BATAS_DISK_AMAN_GB:
        if vonis_a == "KUAT":
            vonis_a = "TERBATAS"
        elif vonis_a == "TERBATAS":
            vonis_a = "TIDAK LAYAK"
        alasan_a.append("PERINGATAN: " + PERINGATAN_DISK)
        alasan_a.append(
            f"Disk bebas saat ini hanya {disk_bebas} GB, jadi vonis diturunkan."
        )
    elif disk_bebas is not None:
        alasan_a.append(f"Disk bebas {disk_bebas} GB: aman di atas batas 40 GB.")
    else:
        # Syarat keras disk tidak terverifikasi: vonis tidak boleh KUAT.
        if vonis_a == "KUAT":
            vonis_a = "TERBATAS"
        alasan_a.append(
            "Disk bebas tidak terbaca: syarat keras ruang disk belum "
            "terverifikasi, vonis dibatasi maksimal TERBATAS."
        )

    # --- Peran B: Akses File & Perintah ---
    sistem = spesifikasi.get("sistem_operasi") or "?"
    if sistem == "Windows":
        shell = "PowerShell / cmd (COMSPEC)"
    else:
        shell = os.environ.get("SHELL") or "/bin/sh"
    alasan_b = [
        "Peran akses pada dasarnya selalu layak: kebutuhan sumber dayanya kecil.",
        f"Sistem operasi: {sistem} ({spesifikasi.get('arsitektur') or '?'}).",
        f"Shell bawaan: {shell}.",
        "Akses tetap terkunci daftar folder boleh-akses dan tercatat di log audit.",
    ]

    return {
        "A": {"nama": "Mesin Render/Produksi", "vonis": vonis_a, "alasan": alasan_a},
        "B": {"nama": "Akses File & Perintah", "vonis": "LAYAK", "alasan": alasan_b},
    }


# ---------------------------------------------------------------------------
# Keterangan resmi mesin
# ---------------------------------------------------------------------------


def buat_keterangan(drive_kerja=None):
    """Hasilkan dict keterangan mesin lengkap (spesifikasi + vonis peran)."""
    spesifikasi = kumpulkan_spesifikasi(drive_kerja)
    return {
        "program": "Sambung",
        "versi": __version__,
        "dibuat_pada": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mesin": spesifikasi,
        "peran": nilai_peran(spesifikasi),
    }


def _baris_md(kunci, nilai):
    return f"| {kunci} | {nilai if nilai not in (None, '') else '— (tidak terbaca)'} |"


def keterangan_ke_markdown(keterangan):
    m = keterangan["mesin"]
    peran = keterangan["peran"]
    gpu_teks = (
        "; ".join(
            f"{g.get('nama')} (VRAM: {g.get('vram_gb')} GB)"
            if g.get("vram_gb") is not None
            else f"{g.get('nama')} (VRAM: tidak terbaca)"
            for g in (m.get("gpu") or [])
        )
        or "Tidak ada GPU terdeteksi"
    )
    baris = [
        "# Keterangan Mesin — Sambung",
        "",
        f"Dibuat: {keterangan['dibuat_pada']} · Sambung v{keterangan['versi']}",
        "",
        "## Spesifikasi",
        "",
        "| Komponen | Nilai |",
        "|---|---|",
        _baris_md(
            "Sistem operasi",
            f"{m.get('sistem_operasi')} {m.get('rilis_os')} ({m.get('versi_os')})",
        ),
        _baris_md("Arsitektur", m.get("arsitektur")),
        _baris_md("Nama host", m.get("nama_host")),
        _baris_md("CPU", m.get("cpu_model")),
        _baris_md("Core fisik", m.get("cpu_fisik")),
        _baris_md("Core logis", m.get("cpu_logis")),
        _baris_md(
            "RAM total",
            f"{m.get('ram_gb')} GB" if m.get("ram_gb") is not None else None,
        ),
        _baris_md("GPU", gpu_teks),
        _baris_md("Drive kerja", m.get("drive_kerja")),
        _baris_md(
            "Disk total",
            f"{m.get('disk_total_gb')} GB"
            if m.get("disk_total_gb") is not None
            else None,
        ),
        _baris_md(
            "Disk bebas",
            f"{m.get('disk_bebas_gb')} GB"
            if m.get("disk_bebas_gb") is not None
            else None,
        ),
        "",
        "## Vonis Peran",
        "",
    ]
    for kunci in ("A", "B"):
        p = peran[kunci]
        baris.append(f"### Peran {kunci} — {p['nama']}: **{p['vonis']}**")
        baris.append("")
        for alasan in p["alasan"]:
            baris.append(f"- {alasan}")
        baris.append("")
    return "\n".join(baris)


def keterangan_ke_teks(keterangan):
    """Laporan teks rapi untuk terminal."""
    m = keterangan["mesin"]
    peran = keterangan["peran"]
    lebar = 58
    baris = [
        "=" * lebar,
        "KETERANGAN MESIN — SAMBUNG v" + keterangan["versi"],
        "=" * lebar,
    ]

    def fld(label, nilai):
        baris.append(
            f"{label:<16}: {nilai if nilai not in (None, '') else '— (tidak terbaca)'}"
        )

    fld(
        "Sistem operasi",
        f"{m.get('sistem_operasi')} {m.get('rilis_os')} ({m.get('versi_os')})",
    )
    fld("Arsitektur", m.get("arsitektur"))
    fld("Nama host", m.get("nama_host"))
    fld("CPU", m.get("cpu_model"))
    fld("Core", f"fisik {m.get('cpu_fisik')} · logis {m.get('cpu_logis')}")
    fld("RAM total", f"{m.get('ram_gb')} GB" if m.get("ram_gb") is not None else None)
    if m.get("gpu"):
        for g in m["gpu"]:
            vram = (
                f"{g['vram_gb']} GB"
                if g.get("vram_gb") is not None
                else "tidak terbaca"
            )
            fld("GPU", f"{g.get('nama')} (VRAM: {vram})")
    else:
        fld("GPU", "Tidak ada GPU terdeteksi")
    fld(
        "Disk",
        f"bebas {m.get('disk_bebas_gb')} GB dari {m.get('disk_total_gb')} GB di {m.get('drive_kerja')}",
    )
    baris.append("-" * lebar)
    for kunci in ("A", "B"):
        p = peran[kunci]
        baris.append(f"Peran {kunci} — {p['nama']}: {p['vonis']}")
        for alasan in p["alasan"]:
            baris.append(f"  - {alasan}")
    baris.append("=" * lebar)
    return "\n".join(baris)


def simpan_keterangan(keterangan, direktori):
    """Simpan keterangan-mesin.json dan .md; kembalikan (path_json, path_md)."""
    os.makedirs(direktori, exist_ok=True)
    path_json = os.path.join(direktori, "keterangan-mesin.json")
    path_md = os.path.join(direktori, "keterangan-mesin.md")
    with open(path_json, "w", encoding="utf-8") as f:
        json.dump(keterangan, f, ensure_ascii=False, indent=2)
    with open(path_md, "w", encoding="utf-8") as f:
        f.write(keterangan_ke_markdown(keterangan))
    return path_json, path_md


# Keterangan lebih tua dari ini dianggap basi (GPU/disk bisa sudah berubah)
# dan dibuat ulang saat dimuat.
UMUR_MAKS_KETERANGAN = timedelta(days=30)


def _keterangan_sah(keterangan):
    return (
        isinstance(keterangan, dict)
        and isinstance(keterangan.get("mesin"), dict)
        and isinstance(keterangan.get("peran"), dict)
    )


def _keterangan_basi(keterangan):
    dibuat = keterangan.get("dibuat_pada")
    if not isinstance(dibuat, str):
        return False
    try:
        waktu = datetime.fromisoformat(dibuat)
    except ValueError:
        return False
    if waktu.tzinfo is None:
        waktu = waktu.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - waktu > UMUR_MAKS_KETERANGAN


def muat_keterangan(direktori):
    """Muat keterangan-mesin.json bila sah dan segar; bila tidak, buat baru.

    Isi yang tidak berbentuk keterangan (tanpa kunci mesin/peran) tidak
    dipakai apa adanya — renderer tidak boleh crash karenanya — dan
    keterangan berumur lebih dari 30 hari dibuat ulang.
    """
    path = os.path.join(direktori, "keterangan-mesin.json")
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                keterangan = json.load(f)
        except (OSError, json.JSONDecodeError):
            keterangan = None
        if _keterangan_sah(keterangan) and not _keterangan_basi(keterangan):
            return keterangan
    return buat_keterangan()
