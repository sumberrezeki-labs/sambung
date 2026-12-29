"""Tes regresi perbaikan audit Ember 10 Des 2026 (S1–S16).

Setiap tes di sini adalah reproduksi cacat nyata dari laporan audit:
di kode lama tes-tes ini gagal, sesudah perbaikan harus hijau.
"""

import json
import os
import socket
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sambung import agen, profil


def spesifikasi(**ubah):
    dasar = {
        "sistem_operasi": "Linux",
        "versi_os": "uji",
        "rilis_os": "1.0",
        "arsitektur": "x86_64",
        "nama_host": "mesin-uji",
        "cpu_model": "CPU Uji",
        "cpu_fisik": 4,
        "cpu_logis": 8,
        "ram_gb": 16.0,
        "gpu": [],
        "drive_kerja": "/tmp",
        "disk_total_gb": 500.0,
        "disk_bebas_gb": 200.0,
    }
    dasar.update(ubah)
    return dasar


class TesKonfigurasiGagalTertutup(unittest.TestCase):
    """Butir 1 (S8 + tambahan): tipe konfigurasi salah harus gagal-tertutup."""

    def setUp(self):
        self.sementara = tempfile.TemporaryDirectory()
        self.dir_data = os.path.join(self.sementara.name, "data")
        os.makedirs(self.dir_data)

    def tearDown(self):
        self.sementara.cleanup()

    def _tulis_konfig(self, isi):
        with open(
            os.path.join(self.dir_data, "sambung.json"), "w", encoding="utf-8"
        ) as f:
            json.dump(isi, f)

    def test_folder_boleh_string_tidak_membuka_root(self):
        self._tulis_konfig({"folder_boleh": "/data"})
        konfig = agen.muat_konfigurasi(self.dir_data)
        self.assertEqual(konfig["folder_boleh"], [])
        nyata, _ = agen.selesaikan_path("/etc/hostname", konfig["folder_boleh"])
        self.assertIsNone(nyata)
        self.assertTrue(konfig["peringatan_konfigurasi"])

    def test_eksekusi_string_false_tetap_mati(self):
        for nilai in ("false", "true", 1, "ya"):
            self._tulis_konfig({"eksekusi_perintah": nilai})
            konfig = agen.muat_konfigurasi(self.dir_data)
            self.assertIs(konfig["eksekusi_perintah"], False, nilai)

    def test_eksekusi_true_persis_hidup(self):
        self._tulis_konfig({"eksekusi_perintah": True})
        self.assertIs(agen.muat_konfigurasi(self.dir_data)["eksekusi_perintah"], True)

    def test_pola_string_dan_regex_rusak_dibuang(self):
        self._tulis_konfig({"pola_perintah_izin": "^echo"})
        self.assertEqual(agen.muat_konfigurasi(self.dir_data)["pola_perintah_izin"], [])
        self._tulis_konfig({"pola_perintah_izin": ["^echo", "[rusak", 42]})
        self.assertEqual(
            agen.muat_konfigurasi(self.dir_data)["pola_perintah_izin"], ["^echo"]
        )

    def test_folder_boleh_isi_bukan_string_dibuang(self):
        self._tulis_konfig({"folder_boleh": ["/tmp", 42, None]})
        konfig = agen.muat_konfigurasi(self.dir_data)
        self.assertEqual(konfig["folder_boleh"], [os.path.abspath("/tmp")])


class TesTokenLahir0600(unittest.TestCase):
    """Butir 8 (S4): token 0600 dan direktori data 0700 sejak lahir."""

    @unittest.skipUnless(os.name == "posix", "mode berkas hanya POSIX")
    def test_mode_token_dan_direktori(self):
        with tempfile.TemporaryDirectory() as akar:
            dir_data = os.path.join(akar, "data-baru")
            agen.buat_token(dir_data)
            mode_token = stat.S_IMODE(
                os.stat(os.path.join(dir_data, "token.txt")).st_mode
            )
            mode_dir = stat.S_IMODE(os.stat(dir_data).st_mode)
            self.assertEqual(mode_token, 0o600)
            self.assertEqual(mode_dir, 0o700)


class TesProfilAudit(unittest.TestCase):
    """Butir 9–11 (S12, S14, S16)."""

    def test_disk_tak_terbaca_menurunkan_vonis(self):
        peran = profil.nilai_peran(
            spesifikasi(
                gpu=[{"nama": "GPU Besar", "vram_gb": 24.0}], disk_bebas_gb=None
            )
        )
        self.assertEqual(peran["A"]["vonis"], "TERBATAS")
        self.assertIn("tidak terbaca", " ".join(peran["A"]["alasan"]))

    def test_keterangan_rusak_dibuat_ulang(self):
        with tempfile.TemporaryDirectory() as dir_data:
            with open(
                os.path.join(dir_data, "keterangan-mesin.json"), "w", encoding="utf-8"
            ) as f:
                json.dump({"foo": 1}, f)
            pengganti = {"mesin": {}, "peran": {}, "dibuat_pada": "baru"}
            with mock.patch.object(
                profil, "buat_keterangan", return_value=pengganti
            ) as buat:
                hasil = profil.muat_keterangan(dir_data)
            buat.assert_called_once()
            self.assertEqual(hasil, pengganti)

    def test_keterangan_basi_dibuat_ulang(self):
        with tempfile.TemporaryDirectory() as dir_data:
            lama = {
                "mesin": spesifikasi(),
                "peran": profil.nilai_peran(spesifikasi()),
                "dibuat_pada": "2020-01-01T00:00:00+00:00",
            }
            with open(
                os.path.join(dir_data, "keterangan-mesin.json"), "w", encoding="utf-8"
            ) as f:
                json.dump(lama, f)
            pengganti = {"mesin": {}, "peran": {}, "dibuat_pada": "baru"}
            with mock.patch.object(
                profil, "buat_keterangan", return_value=pengganti
            ) as buat:
                profil.muat_keterangan(dir_data)
            buat.assert_called_once()

    def test_keterangan_segar_dipakai(self):
        with tempfile.TemporaryDirectory() as dir_data:
            from datetime import datetime, timezone

            segar = {
                "mesin": spesifikasi(),
                "peran": profil.nilai_peran(spesifikasi()),
                "dibuat_pada": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            with open(
                os.path.join(dir_data, "keterangan-mesin.json"), "w", encoding="utf-8"
            ) as f:
                json.dump(segar, f)
            with mock.patch.object(profil, "buat_keterangan") as buat:
                hasil = profil.muat_keterangan(dir_data)
            buat.assert_not_called()
            self.assertEqual(hasil["dibuat_pada"], segar["dibuat_pada"])

    def test_probe_macos_vram_aneh_tidak_crash(self):
        keluaran = json.dumps(
            {
                "SPDisplaysDataType": [
                    {"sppci_model": "GPU Aneh", "spdisplays_vram": "1.2.3 GB"}
                ]
            }
        )
        with mock.patch.object(profil, "_jalankan", return_value=keluaran):
            daftar = profil._gpu_macos()
        self.assertEqual(len(daftar), 1)
        self.assertIsNone(daftar[0]["vram_gb"])


class TesServerAudit(unittest.TestCase):
    """Butir 2–7 (S3, S2, S1, S5, S6, S7) — server sungguhan localhost."""

    def setUp(self):
        self.sementara = tempfile.TemporaryDirectory()
        akar = self.sementara.name
        self.dir_data = os.path.join(akar, "data")
        self.dir_boleh = os.path.join(akar, "boleh")
        for d in (self.dir_data, self.dir_boleh):
            os.makedirs(d)
        with open(
            os.path.join(self.dir_boleh, "contoh.txt"), "w", encoding="utf-8"
        ) as f:
            f.write("halo")
        agen.simpan_konfigurasi(
            self.dir_data,
            {
                "folder_boleh": [self.dir_boleh],
                "eksekusi_perintah": True,
                "pola_perintah_izin": ["^echo"],
            },
        )
        keterangan = {
            "program": "Sambung",
            "versi": "0.1.0",
            "dibuat_pada": "uji",
            "mesin": spesifikasi(),
            "peran": profil.nilai_peran(spesifikasi()),
        }
        with open(
            os.path.join(self.dir_data, "keterangan-mesin.json"), "w", encoding="utf-8"
        ) as f:
            json.dump(keterangan, f)
        self.token = agen.buat_token(self.dir_data)
        self.server = agen.buat_server("127.0.0.1", 0, self.dir_data)
        self.port = self.server.server_address[1]
        self.utas = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.utas.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.sementara.cleanup()

    def _panggil(self, path, token="BENAR", metode="GET", data=None, timeout=10):
        url = f"http://127.0.0.1:{self.port}{path}"
        kepala = {}
        if token == "BENAR":
            kepala["X-Sambung-Token"] = self.token
        elif token:
            kepala["X-Sambung-Token"] = token
        badan = None
        if data is not None:
            badan = json.dumps(data).encode("utf-8")
            kepala["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=badan, headers=kepala, method=metode)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def _mentah(self, permintaan_bytes, timeout=5):
        with socket.create_connection(("127.0.0.1", self.port), timeout=timeout) as s:
            s.sendall(permintaan_bytes)
            s.settimeout(timeout)
            data = b""
            try:
                while b"\r\n\r\n" not in data:
                    potong = s.recv(4096)
                    if not potong:
                        break
                    data += potong
            except TimeoutError:
                pass
            return data

    # Butir 2 (S3)
    def test_perintah_berantai_ditolak(self):
        for perintah in (
            "echo halo; echo BOCOR",
            "echo halo && echo BOCOR",
            "echo halo | cat",
            "echo $(id)",
            "echo halo > /tmp/x",
        ):
            status, _ = self._panggil(
                "/perintah", metode="POST", data={"perintah": perintah}
            )
            self.assertEqual(status, 403, perintah)

    def test_perintah_sederhana_tetap_jalan(self):
        status, isi = self._panggil(
            "/perintah", metode="POST", data={"perintah": "echo halo"}
        )
        self.assertEqual(status, 200)
        self.assertIn("halo", isi["stdout"])

    # Butir 3 (S2)
    def test_tanpa_token_content_length_rusak_tetap_401(self):
        respons = self._mentah(
            b"POST /perintah HTTP/1.1\r\nHost: x\r\n"
            b"Content-Length: abc\r\nConnection: close\r\n\r\n"
        )
        self.assertIn(b"401", respons.split(b"\r\n", 1)[0])

    def test_content_length_rusak_dengan_token_400(self):
        respons = self._mentah(
            b"POST /perintah HTTP/1.1\r\nHost: x\r\n"
            + f"X-Sambung-Token: {self.token}\r\n".encode()
            + b"Content-Length: abc\r\nConnection: close\r\n\r\n"
        )
        self.assertIn(b"400", respons.split(b"\r\n", 1)[0])

    def test_body_terlalu_besar_413_tanpa_dibaca(self):
        respons = self._mentah(
            b"POST /perintah HTTP/1.1\r\nHost: x\r\n"
            + f"X-Sambung-Token: {self.token}\r\n".encode()
            + b"Content-Length: 70000\r\nConnection: close\r\n\r\n"
        )
        self.assertIn(b"413", respons.split(b"\r\n", 1)[0])

    # Butir 4 (S1)
    def test_rotasi_token_berlaku_hidup(self):
        token_baru = agen.buat_token(self.dir_data)
        status_lama, _ = self._panggil("/status")  # token lama
        self.assertEqual(status_lama, 401)
        status_baru, _ = self._panggil("/status", token=token_baru)
        self.assertEqual(status_baru, 200)

    # Butir 5 (S5)
    def test_token_non_ascii_401_dan_teraudit(self):
        respons = self._mentah(
            b"GET /status HTTP/1.1\r\nHost: x\r\n"
            b"X-Sambung-Token: \xe9\xe9\r\nConnection: close\r\n\r\n"
        )
        self.assertIn(b"401", respons.split(b"\r\n", 1)[0])
        with open(os.path.join(self.dir_data, "audit.jsonl"), encoding="utf-8") as f:
            status_terekam = [json.loads(b)["status"] for b in f if b.strip()]
        self.assertIn(401, status_terekam)

    # Butir 6 (S6)
    def test_audit_gagal_endpoint_sensitif_menolak(self):
        path_audit = os.path.join(self.dir_data, "audit.jsonl")
        if os.path.exists(path_audit):
            os.remove(path_audit)
        os.makedirs(path_audit)  # audit.jsonl jadi direktori: tulis pasti gagal
        status, _ = self._panggil("/berkas?path=contoh.txt")
        self.assertEqual(status, 500)
        status_status, _ = self._panggil("/status")
        self.assertEqual(status_status, 200)

    # Butir 7 (S7)
    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO hanya POSIX")
    def test_fifo_ditolak_cepat(self):
        os.mkfifo(os.path.join(self.dir_boleh, "pipa"))
        status, _ = self._panggil("/berkas?path=pipa", timeout=5)
        self.assertIn(status, (403, 415))

    def test_berkas_terlalu_besar_413(self):
        with open(os.path.join(self.dir_boleh, "besar.txt"), "wb") as f:
            f.write(b"x" * (agen.BATAS_BACA_BAYT + 1))
        status, _ = self._panggil("/berkas?path=besar.txt")
        self.assertEqual(status, 413)


if __name__ == "__main__":
    unittest.main()
