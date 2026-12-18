# CBOM sheet export

`qsafe export cbom` writes the rows of the "(CBOM)" inventory table as a
CSV file (UTF-8 with BOM, opens directly in Excel), or as an XLSX workbook
when `-out` ends in `.xlsx`. Each crypto algorithm found
by a scan becomes one row, placed on **Ruj_CryptoMap** (primitive, algorithm
name and size as the map spells them).

The output follows CyberSecurity Malaysia's
[Post-Quantum Cryptography (PQC) Migration Framework](https://mykripto.cybersecurity.my/index.php/services/post-quantum-cryptography-initiatives/documents).
This is a self-assessment aid only: unofficial, not an official form, submission
or certification. Review every row before you submit anything.

## Steps

1. Scan each system and keep the job file instead of sending it to ingest.

   On a server you can log in to (host scan: SSH, VPN, keystores, libraries):

   ```sh
   sudo qsafe agent scan -root / -app "SISTEM-X" -dry-run -out sistem-x-host.json
   ```

   For a web application you can only reach over the network, scan its TLS
   endpoint (needs [testssl.sh](https://testssl.sh); only systems you are
   authorised to assess):

   ```sh
   mkdir -p /tmp/empty
   qsafe agent scan -root /tmp/empty -no-syft -no-cbomkit -app "SISTEM-X" \
     -enable-testssl -testssl-target sistem-x.example.gov.my:443 --i-am-authorised \
     -dry-run -out sistem-x-tls.json
   ```

   Use the same `-app` name for every scan of one system; their rows are merged.

2. Write the assets file and fill in what a scan cannot know:

   ```sh
   qsafe export assets -out assets.json *.json
   ```

   | Key | Column |
   | --- | --- |
   | `no` | Row prefix, e.g. `1.1` gives rows `1.1.1`, `1.1.2`, … |
   | `nama` | Nama Aset / Identifier (Jadual_0 Column_C) |
   | `komponen`, `versiKomponen`, `subKomponen` | Jadual_1 Column_C, D, E |
   | `pustaka`, `versiPustaka` | Crypto library, when the scan did not find one (TLS-only scans never do) |
   | `pendedahan` | `Ya` / `Tidak` |

3. Export:

   ```sh
   qsafe export cbom -assets assets.json -out cbom.xlsx *.json
   ```

   Inputs can also be CycloneDX CBOM JSON. Paste the rows into the sheet; the
   last column, **Catatan (QSafe)**, is not part of the sheet and explains each
   row in Malay: whether the algorithm is listed in Ruj_CryptoMap, how the key
   or algorithm is used, its quantum risk, and where it was found. Locations
   are summarised at the end of the note: one location is shown in full; more
   are counted per directory (`lokasi: /etc/apt/trusted.gpg.d (9),
   /usr/share/keyrings (2), +1 lagi`). English technical terms (*public key*,
   *handshake*, *forward secrecy* …) are kept untranslated; the XLSX output
   sets them in italics, which CSV cannot carry.

## What is filled and how

| Column | Source |
| --- | --- |
| Primitif, Algoritma, Saiz | Ruj_CryptoMap. Algorithms the map does not list (RSA PKCS#1 v1.5, SHA-256, Ed25519, 3DES …) keep their real name under the closest primitive and are flagged in Catatan. |
| Protokol, Versi | The protocol the algorithm was negotiated in (TLS, SSH, IKE, IPsec, OpenVPN, WireGuard). Versions that share a row are listed together, e.g. `1.2, 1.3`. |
| Tujuan | From the primitive: Kerahsiaan, Pertukaran/Persetujuan Kunci, Integriti, Pengesahan, Tandatangan Digital, Terbitan Kunci. Check the wording against the sheet's dropdown. |
| Tempoh Sah Sijil, selepas 2030 | Certificate rows only (`Ya` when it expires on or after 1 Jan 2031). |
| Pustaka | OpenSSL for network protocols when the host scan found it, else the only crypto library found, else the assets file. |
| Kategori Data | `Data-in-Transit` for protocol and certificate rows, `Data-at-Rest` for keystores and key files. Algorithms found only in files are left blank to decide. |

Application-level crypto (password hashing such as bcrypt, database or field
encryption) is not visible to a scan; add those rows by hand.
