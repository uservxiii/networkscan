# NetworkScan — Local Network & Router Security Auditor

Web app sederhana untuk memindai jaringan lokal Anda (Wi-Fi/LAN rumah atau kantor),
mengenali perangkat & router, dan memeriksa apakah router masih memakai
username/password bawaan pabrik.

## ⚠️ Gunakan secara bertanggung jawab

Alat ini hanya boleh dipakai pada **jaringan dan perangkat milik Anda sendiri**,
atau yang Anda punya izin eksplisit untuk mengujinya (mis. jaringan kantor dengan
persetujuan admin IT). Menguji kredensial login pada perangkat milik orang lain
tanpa izin adalah pelanggaran hukum di hampir semua negara.

Untuk alasan ini, aplikasi:
- Hanya mau memindai & menguji alamat IP privat (LAN: 192.168.x.x, 10.x.x.x, 172.16–31.x.x) — alamat publik ditolak.
- Mewajibkan Anda mencentang kotak konfirmasi kepemilikan sebelum tombol "Uji Username/Password Default" berfungsi.
- Membatasi jumlah percobaan kredensial (maks. 12 kombinasi umum) dengan jeda antar-percobaan — ini **bukan** alat brute-force.
- Hanya menguji login lewat HTTP Basic-Auth; untuk router dengan form login kustom, Anda akan diarahkan untuk cek manual.

## Cara menjalankan

1. Install Python 3.9+ (jika belum ada).
2. Buka terminal di folder ini, lalu jalankan:

   ```bash
   pip install -r requirements.txt
   python app.py
   ```

3. Buka browser ke **http://127.0.0.1:5000**
4. Klik **"Mulai Pindai Jaringan"**. Proses ping-sweep memindai seluruh subnet
   /24 tempat komputer Anda terhubung (biasanya 254 alamat), jadi butuh beberapa detik.
5. Router/gateway yang terdeteksi akan otomatis dianalisis (fingerprint vendor,
   lalu opsi uji kredensial default dengan konfirmasi Anda).

## Cara kerja (ringkas)

| Modul | Fungsi |
|---|---|
| `scanner.py` | Ping-sweep subnet lokal + baca tabel ARP sistem operasi (tanpa perlu akses root/admin) untuk menemukan IP & MAC perangkat, serta deteksi gateway default. |
| `fingerprint.py` | Request HTTP(S) ke port admin umum (80/443/8080/8443), baca header `Server` & judul halaman untuk menebak merek router (TP-Link, D-Link, Netgear, Huawei/Indihome, MikroTik, dll). |
| `credcheck.py` | Mencoba daftar kombinasi username/password default yang dipublikasikan oleh vendor (lihat `default_creds.json`) lewat HTTP Basic-Auth, dengan guardrail IP privat + consent + rate-limit. |
| `app.py` | Backend Flask yang menyatukan semua di atas jadi API untuk frontend. |

## Keterbatasan yang jujur

- Deteksi vendor berbasis MAC OUI & banner HTTP adalah **best-effort**, bukan 100% akurat.
- Banyak router modern (terutama modem ISP seperti Indihome/ZTE/Huawei) memakai
  halaman login JavaScript kustom, bukan HTTP Basic-Auth — untuk kasus ini aplikasi
  akan memberi tahu Anda untuk memeriksa manual lewat browser, bukan menebak-nebak field form.
- Ping sweep bisa terblokir oleh firewall perangkat tertentu, sehingga beberapa
  perangkat yang sebenarnya menyala mungkin tidak muncul di daftar.

## Mengganti password default router Anda

Jika aplikasi ini menemukan router Anda masih pakai kredensial default:
1. Login ke panel admin router (biasanya di `192.168.1.1` atau `192.168.0.1`).
2. Masuk ke menu **System / Administration / Management**.
3. Ganti password admin dengan password yang kuat & unik.
4. Simpan dan reboot jika diminta.
