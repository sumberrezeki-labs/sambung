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
- Eksekusi perintah MATI secara bawaan. Bila dinyalakan pun, perintah harus
  cocok dengan pola regex izin (daftar kosong = semua ditolak).
- Semua permintaan — termasuk yang ditolak — dicatat ke ``audit.jsonl``.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import subprocess
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import __version__, profil

BATAS_BACA_BAYT = 1_000_000  # 1 MB
BATAS_KELUARAN = 8_000
TIMEOUT_PERINTAH = 30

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


def _path_konfig(direktori):
    return os.path.join(direktori, "sambung.json")


def _path_token(direktori):
    return os.path.join(direktori, "token.txt")


def _path_audit(direktori):
    return os.path.join(direktori, "audit.jsonl")


def muat_konfigurasi(direktori):
    """Muat sambung.json; buat dengan nilai bawaan aman bila belum ada."""
    os.makedirs(direktori, exist_ok=True)
    path = _path_konfig(direktori)
    konfig = {"folder_boleh": [], "eksekusi_perintah": False, "pola_perintah_izin": []}
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                tersimpan = json.load(f)
            if isinstance(tersimpan, dict):
                konfig.update({k: tersimpan[k] for k in konfig if k in tersimpan})
        except (OSError, json.JSONDecodeError):
            pass
    else:
        simpan_konfigurasi(direktori, konfig)
    konfig["folder_boleh"] = [
        os.path.abspath(os.path.expanduser(str(f)))
        for f in konfig.get("folder_boleh") or []
    ]
    return konfig


def simpan_konfigurasi(direktori, konfig):
    os.makedirs(direktori, exist_ok=True)
    with open(_path_konfig(direktori), "w", encoding="utf-8") as f:
        json.dump(konfig, f, ensure_ascii=False, indent=2)


def buat_token(direktori):
    """Buat token baru, simpan 0600 bila didukung, kembalikan tokennya."""
    os.makedirs(direktori, exist_ok=True)
    token = secrets.token_urlsafe(32)
    path = _path_token(direktori)
    with open(path, "w", encoding="utf-8") as f:
        f.write(token + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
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
    entri = dict(entri)
    entri.setdefault("waktu", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    baris = json.dumps(entri, ensure_ascii=False)
    with _kunci_audit:
        try:
            with open(_path_audit(direktori), "a", encoding="utf-8") as f:
                f.write(baris + "\n")
        except OSError:
            pass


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
        self.token = muat_token(direktori)
        self.keterangan = profil.muat_keterangan(direktori)


def _buat_handler(konteks):
    class Penangan(BaseHTTPRequestHandler):
        server_version = f"Sambung/{__version__}"
        protocol_version = "HTTP/1.1"

        # -- utilitas --
        def log_message(self, format, *args):  # matikan log bawaan stderr
            pass

        def _kirim(self, status, muatan, rincian=""):
            badan = json.dumps(muatan, ensure_ascii=False).encode("utf-8")
            catat_audit(
                konteks.direktori,
                {
                    "metode": self.command,
                    "endpoint": urlparse(self.path).path,
                    "rincian": rincian,
                    "status": status,
                },
            )
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(badan)))
            self.end_headers()
            self.wfile.write(badan)

        def _token_valid(self):
            if not konteks.token:
                return False
            diberi = self.headers.get("X-Sambung-Token")
            if not diberi:
                auth = self.headers.get("Authorization") or ""
                if auth.lower().startswith("bearer "):
                    diberi = auth[7:].strip()
            if not diberi:
                return False
            return hmac.compare_digest(diberi, konteks.token)

        def _wajib_token(self, rincian=""):
            if self._token_valid():
                return True
            pesan = (
                "token belum dibuat; jalankan: sambung token-baru"
                if not konteks.token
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
                        "eksekusi_perintah": bool(
                            konteks.konfig.get("eksekusi_perintah")
                        ),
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
            ukuran = os.path.getsize(nyata)
            if ukuran > BATAS_BACA_BAYT:
                self._kirim(
                    413,
                    {
                        "galat": f"berkas terlalu besar ({ukuran} bayt > {BATAS_BACA_BAYT})"
                    },
                    path_diminta,
                )
                return
            try:
                with open(nyata, "rb") as f:
                    mentah = f.read()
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
            panjang = int(self.headers.get("Content-Length") or 0)
            mentah = self.rfile.read(panjang) if panjang else b""
            try:
                data = json.loads(mentah.decode("utf-8")) if mentah else {}
            except (ValueError, UnicodeDecodeError):
                data = {}
            perintah = str(data.get("perintah") or "")
            if not self._wajib_token(perintah):
                return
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
    os.makedirs(direktori, exist_ok=True)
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
