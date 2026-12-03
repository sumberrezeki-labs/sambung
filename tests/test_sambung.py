"""Tes untuk Sambung — penilaian peran dan keamanan agen.

Jalankan: python3 -m unittest discover -s tests -v
Hanya stdlib; server agen diuji sungguhan di localhost port acak.
"""

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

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


class TesPenilaianPeran(unittest.TestCase):
    def test_gpu_kuat(self):
        peran = profil.nilai_peran(
            spesifikasi(
                gpu=[{"nama": "GPU Besar", "vram_gb": 24.0}],
            )
        )
        self.assertEqual(peran["A"]["vonis"], "KUAT")
        self.assertEqual(peran["B"]["vonis"], "LAYAK")

    def test_vram_kecil_terbatas(self):
        peran = profil.nilai_peran(
            spesifikasi(
                gpu=[{"nama": "GPU Kecil", "vram_gb": 6.0}],
                cpu_logis=2,
                ram_gb=4.0,
            )
        )
        self.assertEqual(peran["A"]["vonis"], "TERBATAS")

    def test_tanpa_gpu_cpu_kuat_terbatas(self):
        peran = profil.nilai_peran(spesifikasi(cpu_logis=16, ram_gb=32.0))
        self.assertEqual(peran["A"]["vonis"], "TERBATAS")
        gabungan = " ".join(peran["A"]["alasan"])
        self.assertIn("Motion Canvas", gabungan)

    def test_mesin_lemah_tidak_layak(self):
        peran = profil.nilai_peran(spesifikasi(cpu_logis=2, ram_gb=4.0))
        self.assertEqual(peran["A"]["vonis"], "TIDAK LAYAK")

    def test_disk_sempit_menurunkan_vonis(self):
        peran = profil.nilai_peran(
            spesifikasi(
                gpu=[{"nama": "GPU Besar", "vram_gb": 24.0}],
                disk_bebas_gb=20.0,
            )
        )
        # KUAT turun jadi TERBATAS karena syarat keras disk.
        self.assertEqual(peran["A"]["vonis"], "TERBATAS")
        gabungan = " ".join(peran["A"]["alasan"])
        self.assertIn("PERINGATAN", gabungan)
        self.assertIn("Wan 2.2", gabungan)

    def test_disk_sempit_mesin_lemah_tetap_tidak_layak_dengan_peringatan(self):
        peran = profil.nilai_peran(
            spesifikasi(
                cpu_logis=2,
                ram_gb=4.0,
                disk_bebas_gb=10.0,
            )
        )
        self.assertEqual(peran["A"]["vonis"], "TIDAK LAYAK")
        self.assertIn("PERINGATAN", " ".join(peran["A"]["alasan"]))


class TesAgen(unittest.TestCase):
    def setUp(self):
        self.sementara = tempfile.TemporaryDirectory()
        akar = self.sementara.name
        self.dir_data = os.path.join(akar, "data")
        self.dir_boleh = os.path.join(akar, "boleh")
        self.dir_rahasia = os.path.join(akar, "rahasia")
        for d in (self.dir_data, self.dir_boleh, self.dir_rahasia):
            os.makedirs(d)
        with open(
            os.path.join(self.dir_boleh, "contoh.txt"), "w", encoding="utf-8"
        ) as f:
            f.write("halo dari folder boleh")
        with open(
            os.path.join(self.dir_rahasia, "rahasia.txt"), "w", encoding="utf-8"
        ) as f:
            f.write("ini rahasia")
        # Konfigurasi: hanya dir_boleh yang boleh diakses; perintah MATI.
        agen.simpan_konfigurasi(
            self.dir_data,
            {
                "folder_boleh": [self.dir_boleh],
                "eksekusi_perintah": False,
                "pola_perintah_izin": [],
            },
        )
        # Keterangan mesin rekaan agar tes deterministik & cepat.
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

    def _panggil(self, path, token="BENAR", metode="GET", data=None):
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
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_tanpa_token_401(self):
        status, _ = self._panggil("/status", token=None)
        self.assertEqual(status, 401)

    def test_token_salah_401(self):
        status, _ = self._panggil("/status", token="token-ngawur")
        self.assertEqual(status, 401)

    def test_status_ok(self):
        status, isi = self._panggil("/status")
        self.assertEqual(status, 200)
        self.assertEqual(isi["program"], "Sambung")
        self.assertIn("vonis", isi["peran"]["A"])
        self.assertFalse(isi["eksekusi_perintah"])

    def test_baca_berkas_boleh(self):
        status, isi = self._panggil("/berkas?path=contoh.txt")
        self.assertEqual(status, 200)
        self.assertEqual(isi["isi"], "halo dari folder boleh")

    def test_daftar_direktori_boleh(self):
        status, isi = self._panggil("/berkas?path=.")
        self.assertEqual(status, 200)
        self.assertEqual(isi["tipe"], "direktori")
        self.assertIn("contoh.txt", [e["nama"] for e in isi["isi"]])

    def test_traversal_relatif_ditolak(self):
        status, _ = self._panggil("/berkas?path=../rahasia/rahasia.txt")
        self.assertEqual(status, 403)

    def test_path_absolut_luar_ditolak(self):
        target = os.path.join(self.dir_rahasia, "rahasia.txt")
        status, _ = self._panggil(f"/berkas?path={target}")
        self.assertEqual(status, 403)

    def test_symlink_keluar_ditolak(self):
        tautan = os.path.join(self.dir_boleh, "tautan-keluar")
        try:
            os.symlink(os.path.join(self.dir_rahasia, "rahasia.txt"), tautan)
        except (OSError, NotImplementedError):
            self.skipTest("symlink tidak didukung di platform ini")
        status, _ = self._panggil("/berkas?path=tautan-keluar")
        self.assertEqual(status, 403)

    def test_perintah_mati_bawaan_403(self):
        status, isi = self._panggil(
            "/perintah", metode="POST", data={"perintah": "echo halo"}
        )
        self.assertEqual(status, 403)
        self.assertIn("MATI", isi["galat"])

    def test_audit_tertulis_termasuk_penolakan(self):
        self._panggil("/status", token=None)  # 401
        self._panggil("/berkas?path=../rahasia/rahasia.txt")  # 403
        self._panggil("/status")  # 200
        path_audit = os.path.join(self.dir_data, "audit.jsonl")
        self.assertTrue(os.path.exists(path_audit))
        with open(path_audit, encoding="utf-8") as f:
            entri = [json.loads(b) for b in f if b.strip()]
        status_terekam = [e["status"] for e in entri]
        self.assertIn(401, status_terekam)
        self.assertIn(403, status_terekam)
        self.assertIn(200, status_terekam)


if __name__ == "__main__":
    unittest.main()
