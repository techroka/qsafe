# Third-party software

QSafe's own code is in this repository. It uses, invokes or interoperates with
the following third-party projects. None of them is vendored into this repository.

## External tools run as separate processes

| Project | Licence | How QSafe uses it | Upstream |
| --- | --- | --- | --- |
| Syft (Anchore) | Apache-2.0 | Subprocess (`syft dir:... -o cyclonedx-json`) or `docker run anchore/syft` | https://github.com/anchore/syft |
| Grype (Anchore) | Apache-2.0 | Subprocess on a Syft SBOM, or `docker run anchore/grype` (optional, off by default). Downloads its vulnerability database from Anchore unless run with `-grype-offline` | https://github.com/anchore/grype |
| CBOMkit-theia | Apache-2.0 | Subprocess (`cbomkit-theia dir ...`), optional docker image you supply | https://github.com/cbomkit/cbomkit-theia (originally published by IBM) |
| testssl.sh | GPL-2.0 | Separate, unmodified process via its CLI (`--jsonfile`); output parsed. Off by default; needs `-enable-testssl` and authorisation | https://github.com/testssl/testssl.sh |
| Zeek | BSD-3-Clause | QSafe only parses Zeek's `ssl.log` / `x509.log` output; Zeek itself is not run | https://zeek.org/ / https://github.com/zeek/zeek |

### testssl.sh (GPLv2) notice and source offer

testssl.sh is written by Dirk Wetter and contributors and is licensed under the
GNU General Public License version 2. Upstream source:
https://github.com/testssl/testssl.sh

QSafe never vendors, links, embeds or modifies testssl.sh. The `scanners/testssl`
package only executes a `testssl.sh` binary that the operator installs separately,
as an independent program, and reads the JSON file it writes. QSafe's own code is
therefore not a derivative work of testssl.sh.

QSafe does not currently distribute testssl.sh. If a QSafe release or container
image ever includes a copy of testssl.sh, that copy is unmodified upstream
software licensed under the GNU General Public License version 2. The complete
corresponding source code for the version distributed is available from the
upstream project at https://github.com/testssl/testssl.sh. We will also provide
it on request, for at least three years from the date we distribute that version,
for no more than the cost of physically performing the distribution.

## Infrastructure used in development

| Project | Licence | Use | Upstream |
| --- | --- | --- | --- |
| PostgreSQL 16 (`postgres:16-alpine`) | PostgreSQL Licence | Database | https://www.postgresql.org/ |
| SeaweedFS 4.56 (`chrislusf/seaweedfs:4.56`) | Apache-2.0 | S3-compatible object store (replaces MinIO, see docs/REVISIONS.md) | https://github.com/seaweedfs/seaweedfs |
| Go toolchain (`golang:1.25-bookworm`) | BSD-3-Clause | Build/test when no local Go is installed | https://go.dev/ |

## Go module dependencies (linked into the binaries)

| Module | Licence | Upstream |
| --- | --- | --- |
| github.com/jackc/pgx/v5 | MIT | https://github.com/jackc/pgx |
| github.com/jackc/puddle/v2 (indirect, via pgxpool) | MIT | https://github.com/jackc/puddle |
| github.com/jackc/pgpassfile (indirect) | MIT | https://github.com/jackc/pgpassfile |
| github.com/jackc/pgservicefile (indirect) | MIT | https://github.com/jackc/pgservicefile |
| golang.org/x/text (indirect) | BSD-3-Clause | https://go.googlesource.com/text |
| golang.org/x/sync (indirect) | BSD-3-Clause | https://go.googlesource.com/sync |
| Go standard library | BSD-3-Clause | https://go.dev/ |

`go.sum` also lists test-only modules of those dependencies (for example
testify, go-spew, go-difflib, yaml.v3). They are not compiled into QSafe binaries.

The S3 client in `blob/` is QSafe's own small SigV4 implementation; no AWS or
MinIO SDK is used.

## npm packages bundled into the web dashboard build (`web/dist`)

| Package | Licence | Upstream |
| --- | --- | --- |
| react, react-dom, scheduler | MIT | https://github.com/facebook/react |
| react-router, react-router-dom | MIT | https://github.com/remix-run/react-router |
| cookie (via react-router) | MIT | https://github.com/jshttp/cookie |
| set-cookie-parser (via react-router) | MIT | https://github.com/nfriedly/set-cookie-parser |
| `@techroka/ui` (Techroka shared components) | Apache-2.0 | https://github.com/techroka/website/tree/main/components |
| Instrument Sans (`@fontsource-variable/instrument-sans`) | OFL-1.1 | https://github.com/Instrument/instrument-sans |
| Geist Mono (`@fontsource-variable/geist-mono`) | OFL-1.1 | https://github.com/vercel/geist-font |

Build- and test-only tools (Vite, Vitest, TypeScript, `@vitejs/plugin-react`,
`@types/*`) are declared in `web/package.json` as dev dependencies and are not
shipped in the build output. Exact versions are pinned in `web/package-lock.json`.

## Network use by third-party tools

QSafe itself sends nothing anywhere except the signed job to the ingest URL you
configure. Third-party tools it can start:

* Syft and Grype run with `SYFT_CHECK_FOR_APP_UPDATE=false` /
  `GRYPE_CHECK_FOR_APP_UPDATE=false`, so they do not check for updates.
* Grype, if you enable it, downloads its vulnerability database from Anchore
  on first use and when the cached copy is stale. `-grype-offline` sets
  `GRYPE_DB_AUTO_UPDATE=false` and `GRYPE_DB_VALIDATE_AGE=false` so it only
  uses a database you already have.
* The docker fallbacks (`docker run anchore/syft`, `anchore/grype`, or an image
  you name) may pull the image from its registry if it is not present locally.
* testssl.sh connects to the targets you list, and only when enabled and
  authorised (see README).

## Trademarks

Names of third-party products (for example IBM Guardium, Syft, Grype, Zeek)
are used only to identify those products for comparison or compatibility. No
affiliation with or endorsement by their owners is implied. Trademarks belong
to their respective owners. See TRADEMARKS.md.
