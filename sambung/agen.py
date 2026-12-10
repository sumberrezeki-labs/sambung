"""Agen konektor Sambung.

Server HTTP kecil (stdlib ``http.server``) yang melayani agen AI lewat
jaringan privat — secara bawaan hanya bind ke 127.0.0.1. Untuk dipakai
lintas mesin, arahkan ``--host`` ke alamat Tailscale mesin ini (jaringan
privat Tailscale adalah jalur resmi kami; JANGAN pakai Funnel/pintu publik).

Model keamanan:
- Setiap permintaan wajib membawa token (header ``X-Sambung-Token`` atau
  ``Authorization: Bearer ...``). Token dibuat lokal, disimpan dengan izin
  berkas 0600 bila OS mendukung.
- Berkas hanya bisa dibaca dari folder daftar-boleh (allowlist) di
  ``sambung.json``. Path dinormalisasi penuh (realpath) sehingga traversal
  ``..`` dan symlink keluar allowlist ditolak 403.
- Eksekusi perintah MATI secara bawaan (hanya hidup bila konfigurasi persis
  boolean ``true``). Bila dinyalakan pun, perintah bermetakarakter shell
  ditolak dan sisanya harus cocok pola regex izin (kosong = semua ditolak).
- Konfigurasi salah tipe gagal-tertutup ke nilai aman + peringatan.
- Semua permintaan — termasuk yang ditolak — dicatat ke ``audit.jsonl``;
  bila audit gagal ditulis, endpoint sensitif menolak melayani.
- Rotasi token (``sambung token-baru``) berlaku hidup tanpa restart.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import __version__, profil

BATAS_BACA_BAYT = 1_000_000  # 1 MB
BATAS_BODY_BAYT = 64 * 1024  # body POST maksimum 64 KiB
BATAS_KELUARAN = 8_000
TIMEOUT_PERINTAH = 30

# Metakarakter shell yang menolak perintah sebelum pencocokan pola izin:
# pola regex saja tidak cukup aman selama perintah dijalankan lewat shell.
METAKARAKTER_SHELL = frozenset(";&|`$><\n\r")

# Endpoint yang menolak melayani bila log audit tidak bisa ditulis.
ENDPOINT_SENSITIF = frozenset({"/berkas", "/perintah"})

_kunci_audit = threading.Lock()


# ---------------------------------------------------------------------------
# Direktori data & konfigurasi
# ---------------------------------------------------------------------------


def dir_data(eksplisit=None):
    """Folder data Sambung: argumen > env SAMBUNG_DIR > ~/.sambung."""
    if eksplisit:
        return os.path.abspath(eksplisit)
    dari_env = os.environ.get("SAMBUNG_DIR")
    if dari_env:
        return os.path.abspath(dari_env)
    return os.path.join(os.path.expanduser("~"), ".sambung")


def _pastikan_dir_data(direktori):
    """Buat direktori data dengan izin 0700 bila OS mendukung."""
    os.makedirs(direktori, mode=0o700, exist_ok=True)


def _path_konfig(direktori):
    return os.path.join(direktori, "sambung.json")


def _path_token(direktori):
    return os.path.join(direktori, "token.txt")


def _path_audit(direktori):
    return os.path.join(direktori, "audit.jsonl")


def muat_konfigurasi(direktori):
    """Muat sambung.json; buat dengan nilai bawaan aman bila belum ada.

    Validasi tipe gagal-tertutup: nilai salah tipe TIDAK ditafsirkan
    longgar (string folder_boleh tidak diiterasi per karakter, string
    "false" tidak menyalakan eksekusi) melainkan diganti nilai aman
    bawaan dan dicatat di ``peringatan_konfigurasi``.
    """
    _pastikan_dir_data(direktori)
    path = _path_konfig(direktori)
    konfig = {"folder_boleh": [], "eksekusi_perintah": False, "pola_perintah_izin": []}
    peringatan = []
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                tersimpan = json.load(f)
        except (OSError, json.JSONDecodeError) as galat:
            peringatan.append(
                f"sambung.json tidak terbaca ({galat}); memakai nilai aman bawaan."
            )
            tersimpan = None
        if isinstance(tersimpan, dict):
            konfig.update({k: tersimpan[k] for k in konfig if k in tersimpan})
        elif tersimpan is not None:
            peringatan.append(
                "sambung.json bukan objek JSON; memakai nilai aman bawaan."
            )
    else:
        simpan_konfigurasi(direktori, konfig)

    folder = konfig.get("folder_boleh")
    if not isinstance(folder, list):
        if folder is not None:
            peringatan.append(
                "folder_boleh wajib list string; nilai sekarang diabaikan "
                "(daftar kosong = semua path ditolak)."
            )
        folder = []
    folder_bersih = []
    for entri in folder:
        if isinstance(entri, str) and entri:
            folder_bersih.append(os.path.abspath(os.path.expanduser(entri)))
        else:
            peringatan.append(f"entri folder_boleh bukan string diabaikan: {entri!r}")
    konfig["folder_boleh"] = folder_bersih

    if konfig.get("eksekusi_perintah") is not True:
        if konfig.get("eksekusi_perintah") not in (False, None):
            peringatan.append(
                "eksekusi_perintah hanya hidup bila persis true (boolean); "
                "nilai sekarang dianggap MATI."
            )
        konfig["eksekusi_perintah"] = False

    pola = konfig.get("pola_perintah_izin")
    if not isinstance(pola, list):
        if pola is not None:
            peringatan.append(
                "pola_perintah_izin wajib list string; nilai sekarang diabaikan."
            )
        pola = []
    pola_bersih = []
    for entri in pola:
        if not isinstance(entri, str) or not entri:
            peringatan.append(
                f"entri pola_perintah_izin bukan string diabaikan: {entri!r}"
            )
            continue
        try:
            re.compile(entri)
        except re.error as galat:
            peringatan.append(
                f"pola_perintah_izin tidak valid diabaikan: {entri!r} ({galat})"
            )
            continue
        pola_bersih.append(entri)
    konfig["pola_perintah_izin"] = pola_bersih

    konfig["peringatan_konfigurasi"] = peringatan
    return konfig


def simpan_konfigurasi(direktori, konfig):
    _pastikan_dir_data(direktori)
    with open(_path_konfig(direktori), "w", encoding="utf-8") as f:
        json.dump(konfig, f, ensure_ascii=False, indent=2)


def buat_token(direktori):
    """Buat token baru, simpan 0600 sejak lahir, kembalikan tokennya.

    Berkas dibuka dengan mode 0600 dari awal (bukan chmod sesudah tulis),
    dan fchmod mengetatkan berkas lama yang izinnya lebih longgar.
    Server yang sedang berjalan memuat ulang token dari berkas, jadi
    rotasi langsung mencabut token lama.
    """
    _pastikan_dir_data(direktori)
    token = secrets.token_urlsafe(32)
    path = _path_token(direktori)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except (OSError, AttributeError):
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = None
            f.write(token + "\n")
    finally:
        if fd is not None:
            os.close(fd)
    return token


def muat_token(direktori):
    path = _path_token(direktori)
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            token = f.read().strip()
        return token or None
    except OSError:
        return None


def catat_audit(direktori, entri):
    """Tulis satu entri audit; kembalikan True bila berhasil.

    Kegagalan tidak ditelan diam-diam: dicetak ke stderr dan pemanggil
    (endpoint sensitif) menolak melayani sampai audit pulih.
    """
    entri = dict(entri)
    entri.setdefault("waktu", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    baris = json.dumps(entri, ensure_ascii=False)
    with _kunci_audit:
        try:
            with open(_path_audit(direktori), "a", encoding="utf-8") as f:
                f.write(baris + "\n")
            return True
        except OSError as galat:
            print(f"PERINGATAN: log audit gagal ditulis: {galat}", file=sys.stderr)
            return False


# ---------------------------------------------------------------------------
# Validasi path allowlist
# ---------------------------------------------------------------------------


def _di_dalam(path_real, akar_real):
    try:
        return os.path.commonpath([path_real, akar_real]) == akar_real
    except ValueError:
        return False


def selesaikan_path(path_diminta, folder_boleh):
    """Petakan path permintaan ke path nyata di dalam allowlist.

    Mengembalikan (path_real, None) bila diizinkan, atau (None, alasan).
    Normalisasi memakai realpath sehingga ``..`` dan symlink yang keluar
    dari allowlist tertangkap.
    """
    if not path_diminta:
        return None, "parameter path kosong"
    if not folder_boleh:
        return None, "daftar folder boleh-akses kosong"
    akar_list = [os.path.realpath(f) for f in folder_boleh]

    kandidat = []
    if os.path.isabs(path_diminta):
        kandidat.append(os.path.realpath(path_diminta))
    else:
        for akar in akar_list:
            kandidat.append(os.path.realpath(os.path.join(akar, path_diminta)))

    for calon in kandidat:
        for akar in akar_list:
            if _di_dalam(calon, akar):
                return calon, None
    return None, "path di luar folder boleh-akses"


# ---------------------------------------------------------------------------
# Server HTTP
# ---------------------------------------------------------------------------


class _Konteks:
    def __init__(self, direktori):
        self.direktori = direktori
        self.konfig = muat_konfigurasi(direktori)
        self.keterangan = profil.muat_keterangan(direktori)
        self._kunci_token = threading.Lock()
        self._token = None
        self._token_mtime = None
        self.token_terkini()

    def token_terkini(self):
        """Token aktif; dimuat ulang dari berkas bila mtime berubah.

        Dengan ini ``sambung token-baru`` langsung mencabut token lama
        pada server yang sedang berjalan, tanpa restart.
        """
        path = _path_token(self.direktori)
        try:
            mtime = os.stat(path).st_mtime_ns
        except OSError:
            mtime = None
        with self._kunci_token:
            if mtime != self._token_mtime:
                self._token = muat_token(self.direktori)
                self._token_mtime = mtime
            return self._token


def _buat_handler(konteks):
    class Penangan(BaseHTTPRequestHandler):
        server_version = f"Sambung/{__version__}"
        protocol_version = "HTTP/1.1"
        timeout = 10  # batas baca soket: koneksi menggantung tidak mengikat thread

        # -- utilitas --
        def log_message(self, format, *args):  # matikan log bawaan stderr
            pass

        def _kirim(self, status, muatan, rincian=""):
            endpoint = urlparse(self.path).path
            teraudit = catat_audit(
                konteks.direktori,
                {
                    "metode": self.command,
                    "endpoint": endpoint,
                    "rincian": rincian,
                    "status": status,
                },
            )
            if not teraudit and endpoint in ENDPOINT_SENSITIF and status < 500:
                # Tanpa jejak audit, endpoint sensitif tidak melayani.
                status = 500
                muatan = {
                    "galat": "log audit tidak bisa ditulis; "
                    "endpoint sensitif menolak melayani sampai audit pulih"
                }
            badan = json.dumps(muatan, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(badan)))
            self.end_headers()
            self.wfile.write(badan)

        def _token_valid(self):
            token = konteks.token_terkini()
            if not token:
                return False
            diberi = self.headers.get("X-Sambung-Token")
            if not diberi:
                auth = self.headers.get("Authorization") or ""
                if auth.lower().startswith("bearer "):
                    diberi = auth[7:].strip()
            if not diberi:
                return False
            # Bandingkan sebagai byte: header non-ASCII tidak membuat crash.
            return hmac.compare_digest(
                diberi.encode("utf-8", "surrogateescape"),
                token.encode("utf-8", "surrogateescape"),
            )

        def _wajib_token(self, rincian=""):
            if self._token_valid():
                return True
            pesan = (
                "token belum dibuat; jalankan: sambung token-baru"
                if not konteks.token_terkini()
                else "token tidak ada atau salah"
            )
            self._kirim(401, {"galat": pesan}, rincian or "autentikasi gagal")
            return False

        # -- endpoint --
        def do_GET(self):
            terurai = urlparse(self.path)
            rute = terurai.path
            if rute == "/status":
                if not self._wajib_token("status"):
                    return
                peran = konteks.keterangan.get("peran", {})
                self._kirim(
                    200,
                    {
                        "program": "Sambung",
                        "versi": __version__,
                        "peran": {
                            "A": {
                                "nama": peran.get("A", {}).get("nama"),
                                "vonis": peran.get("A", {}).get("vonis"),
                            },
                            "B": {
                                "nama": peran.get("B", {}).get("nama"),
                                "vonis": peran.get("B", {}).get("vonis"),
                            },
                        },
                        "eksekusi_perintah": konteks.konfig.get("eksekusi_perintah")
                        is True,
                        "folder_boleh": konteks.konfig.get("folder_boleh", []),
                    },
                    "status",
                )
            elif rute == "/profil":
                if not self._wajib_token("profil"):
                    return
                self._kirim(200, konteks.keterangan, "profil")
            elif rute == "/berkas":
                params = parse_qs(terurai.query)
                path_diminta = (params.get("path") or [""])[0]
                if not self._wajib_token(path_diminta):
                    return
                self._layani_berkas(path_diminta)
            else:
                if not self._wajib_token(rute):
                    return
                self._kirim(404, {"galat": "endpoint tidak dikenal"}, rute)

        def _layani_berkas(self, path_diminta):
            nyata, alasan = selesaikan_path(
                path_diminta, konteks.konfig.get("folder_boleh") or []
            )
            if nyata is None:
                self._kirim(403, {"galat": alasan}, path_diminta)
                return
            if not os.path.exists(nyata):
                self._kirim(404, {"galat": "tidak ditemukan"}, path_diminta)
                return
            if os.path.isdir(nyata):
                isi = []
                for nama in sorted(os.listdir(nyata)):
                    lengkap = os.path.join(nyata, nama)
                    isi.append(
                        {
                            "nama": nama,
                            "tipe": "direktori" if os.path.isdir(lengkap) else "berkas",
                            "ukuran": os.path.getsize(lengkap)
                            if os.path.isfile(lengkap)
                            else None,
                        }
                    )
                self._kirim(
                    200, {"tipe": "direktori", "path": nyata, "isi": isi}, path_diminta
                )
                return
            try:
                info = os.stat(nyata)
            except OSError:
                self._kirim(404, {"galat": "tidak ditemukan"}, path_diminta)
                return
            if not stat.S_ISREG(info.st_mode):
                # FIFO/perangkat/soket: membuka bisa menggantung selamanya.
                self._kirim(
                    415,
                    {"galat": "bukan berkas reguler; hanya berkas biasa yang dilayani"},
                    path_diminta,
                )
                return
            if info.st_size > BATAS_BACA_BAYT:
                self._kirim(
                    413,
                    {
                        "galat": f"berkas terlalu besar ({info.st_size} bayt > {BATAS_BACA_BAYT})"
                    },
                    path_diminta,
                )
                return
            try:
                with open(nyata, "rb") as f:
                    # Baca terbatas: berkas yang tumbuh sesudah cek ukuran
                    # tetap tidak dibaca tanpa batas.
                    mentah = f.read(BATAS_BACA_BAYT + 1)
                if len(mentah) > BATAS_BACA_BAYT:
                    self._kirim(
                        413,
                        {"galat": f"berkas terlalu besar (> {BATAS_BACA_BAYT} bayt)"},
                        path_diminta,
                    )
                    return
                teks = mentah.decode("utf-8")
            except (OSError, UnicodeDecodeError):
                self._kirim(
                    415,
                    {"galat": "berkas biner/tidak terbaca sebagai teks UTF-8"},
                    path_diminta,
                )
                return
            self._kirim(
                200, {"tipe": "berkas", "path": nyata, "isi": teks}, path_diminta
            )

        def do_POST(self):
            terurai = urlparse(self.path)
            if terurai.path != "/perintah":
                if not self._wajib_token(terurai.path):
                    return
                self._kirim(404, {"galat": "endpoint tidak dikenal"}, terurai.path)
                return
            # Autentikasi DULU: body tidak dibaca untuk permintaan tanpa token.
            if not self._wajib_token("/perintah"):
                self.close_connection = True
                return
            try:
                panjang = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self.close_connection = True
                self._kirim(400, {"galat": "Content-Length tidak valid"}, "/perintah")
                return
            if panjang < 0:
                self.close_connection = True
                self._kirim(400, {"galat": "Content-Length tidak valid"}, "/perintah")
                return
            if panjang > BATAS_BODY_BAYT:
                self.close_connection = True
                self._kirim(
                    413,
                    {"galat": f"body terlalu besar (> {BATAS_BODY_BAYT} bayt)"},
                    "/perintah",
                )
                return
            mentah = self.rfile.read(panjang) if panjang else b""
            try:
                data = json.loads(mentah.decode("utf-8")) if mentah else {}
            except (ValueError, UnicodeDecodeError):
                data = {}
            if not isinstance(data, dict):
                data = {}
            perintah = str(data.get("perintah") or "")
            if not konteks.konfig.get("eksekusi_perintah"):
                self._kirim(
                    403,
                    {
                        "galat": "eksekusi perintah MATI (bawaan). "
                        "Nyalakan lewat sambung.json bila benar-benar perlu."
                    },
                    perintah,
                )
                return
            if any(karakter in METAKARAKTER_SHELL for karakter in perintah):
                self._kirim(
                    403,
                    {
                        "galat": "perintah bermetakarakter shell ditolak "
                        "(rantai perintah tidak diizinkan)"
                    },
                    perintah,
                )
                return
            pola_list = konteks.konfig.get("pola_perintah_izin") or []
            cocok = any(
                re.search(pola, perintah)
                for pola in pola_list
                if isinstance(pola, str) and pola
            )
            if not cocok:
                self._kirim(
                    403, {"galat": "perintah tidak cocok pola izin mana pun"}, perintah
                )
                return
            try:
                hasil = subprocess.run(
                    perintah,
                    shell=True,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=TIMEOUT_PERINTAH,
                )
                self._kirim(
                    200,
                    {
                        "kode_keluar": hasil.returncode,
                        "stdout": (hasil.stdout or "")[:BATAS_KELUARAN],
                        "stderr": (hasil.stderr or "")[:BATAS_KELUARAN],
                    },
                    perintah,
                )
            except subprocess.TimeoutExpired:
                self._kirim(
                    408,
                    {"galat": f"perintah melewati batas {TIMEOUT_PERINTAH} detik"},
                    perintah,
                )

    return Penangan


def buat_server(host="127.0.0.1", port=8765, direktori=None):
    """Buat (belum jalankan) server agen pada host/port dan direktori data."""
    direktori = dir_data(direktori)
    _pastikan_dir_data(direktori)
    konteks = _Konteks(direktori)
    server = ThreadingHTTPServer((host, port), _buat_handler(konteks))
    server.daemon_threads = True
    return server


def layani(host="127.0.0.1", port=8765, direktori=None):
    server = buat_server(host, port, direktori)
    alamat = server.server_address
    print(f"Sambung v{__version__} melayani di http://{alamat[0]}:{alamat[1]}")
    print("Berhenti dengan Ctrl+C.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBerhenti.")
    finally:
        server.server_close()
