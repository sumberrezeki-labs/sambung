"""Antarmuka baris perintah Sambung.

Perintah:
- ``sambung profil``      — analisa mesin ini dan tulis keterangan resminya.
- ``sambung token-baru``  — buat/ganti token akses agen (ditampilkan sekali).
- ``sambung layani``      — jalankan agen konektor (bawaan: 127.0.0.1 saja).
"""

from __future__ import annotations

import argparse
import sys

from . import __version__, agen, profil


def _cmd_profil(args):
    keterangan = profil.buat_keterangan()
    direktori = agen.dir_data(args.dir)
    path_json, path_md = profil.simpan_keterangan(keterangan, direktori)
    print(profil.keterangan_ke_teks(keterangan))
    print()
    print(f"Keterangan tertulis: {path_json}")
    print(f"                     {path_md}")
    return 0


def _cmd_token_baru(args):
    direktori = agen.dir_data(args.dir)
    token = agen.buat_token(direktori)
    print("Token baru dibuat dan disimpan (izin berkas 0600 bila didukung OS).")
    print("Server yang sedang berjalan langsung memakai token baru ini;")
    print("token lama tercabut tanpa perlu restart.")
    print("Berikan token ini hanya kepada agen tepercaya Anda:")
    print()
    print(token)
    return 0


def _cmd_layani(args):
    direktori = agen.dir_data(args.dir)
    if not agen.muat_token(direktori):
        print(
            "Token belum ada. Jalankan dulu: sambung token-baru",
            file=sys.stderr,
        )
        return 2
    konfig = agen.muat_konfigurasi(direktori)
    for peringatan in konfig.get("peringatan_konfigurasi") or []:
        print(f"PERINGATAN konfigurasi: {peringatan}", file=sys.stderr)
    if not konfig.get("folder_boleh"):
        print(
            "Catatan: folder_boleh masih kosong di sambung.json — "
            "endpoint /berkas akan menolak semua path sampai diisi."
        )
    print(f"Direktori data: {direktori}")
    print(
        f"Eksekusi perintah: {'HIDUP' if konfig.get('eksekusi_perintah') else 'MATI (bawaan aman)'}"
    )
    agen.layani(host=args.host, port=args.port, direktori=direktori)
    return 0


def buat_parser():
    parser = argparse.ArgumentParser(
        prog="sambung",
        description="Konektor PC untuk agen AI: analisa dulu kemampuannya, "
        "akses terkunci daftar-putih, semua tercatat.",
    )
    parser.add_argument("--versi", action="version", version=f"Sambung {__version__}")
    sub = parser.add_subparsers(dest="perintah", required=True)

    p_profil = sub.add_parser(
        "profil", help="Analisa mesin ini dan tulis keterangan resminya."
    )
    p_profil.add_argument(
        "--dir",
        default=None,
        help="Direktori data Sambung (bawaan: $SAMBUNG_DIR atau ~/.sambung).",
    )
    p_profil.set_defaults(fungsi=_cmd_profil)

    p_token = sub.add_parser("token-baru", help="Buat token akses baru untuk agen.")
    p_token.add_argument(
        "--dir",
        default=None,
        help="Direktori data Sambung (bawaan: $SAMBUNG_DIR atau ~/.sambung).",
    )
    p_token.set_defaults(fungsi=_cmd_token_baru)

    p_layani = sub.add_parser("layani", help="Jalankan agen konektor.")
    p_layani.add_argument(
        "--host",
        default="127.0.0.1",
        help="Alamat bind (bawaan 127.0.0.1; untuk lintas mesin "
        "gunakan alamat Tailscale mesin ini, BUKAN 0.0.0.0 publik).",
    )
    p_layani.add_argument("--port", type=int, default=8765)
    p_layani.add_argument(
        "--dir",
        default=None,
        help="Direktori data Sambung (bawaan: $SAMBUNG_DIR atau ~/.sambung).",
    )
    p_layani.set_defaults(fungsi=_cmd_layani)

    return parser


def main(argv=None):
    parser = buat_parser()
    args = parser.parse_args(argv)
    return args.fungsi(args)


if __name__ == "__main__":
    raise SystemExit(main())
