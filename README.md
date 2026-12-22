# Upload Arsenal

A file-upload testing toolkit for **authorized** bug bounty, pentest and CTF
work. One command generates a catalogued suite of upload payloads and fuzzing
wordlists, replays them against a request you captured, and catches the
call-backs — each file documented in a manifest so you always know what it
tests and how to use it.

> ⚠️ **Authorized use only.** By default the tool emits *proof-of-concept*
> payloads (a harmless marker) — the kind you attach to a bug bounty report.
> Working exploits (reverse shells, real command execution, decompression
> bombs, pixel floods) are generated **only** under the `pentest`/`ctf`
> profiles with an explicit confirmation flag. Nothing is ever sent
> automatically: sending is always a manual step against a request you supply.

Pure Python 3, **no external dependencies**.

## Install

```bash
git clone https://github.com/marcelo1195/Upload-Arsenal.git
cd Upload-Arsenal
pip install -e .            # provides the `upload-arsenal` command
# or run in place:
python3 -m upload_arsenal --help
```

## One binary, five subcommands

```
upload-arsenal gen       generate the test suite
upload-arsenal send      replay payloads against a captured request
upload-arsenal listen    run the OOB callback listener (and arm payloads)
upload-arsenal find      locate where an uploaded file was stored
upload-arsenal export    export payloads as Burp/ffuf/curl requests
```

## 60-second demo

```bash
# 1. Generate a safe PoC suite for an Apache/PHP target (bug bounty default).
upload-arsenal gen --target apache-php -o suite

# 2. Save the upload request from Burp/Caido as request.txt, then replay the
#    whole extension x Content-Type x magic-byte matrix through it.
upload-arsenal send --matrix suite/matrix/cases.json -r request.txt

# 3. Anything accepted? Find where it landed.
upload-arsenal find -m suite -r request.txt
```

Everything is catalogued in `suite/index.md` (human) and `suite/index.json`
(machine), plus a `report.html` you can attach to a writeup.

## Profiles — the safe/real split

| Profile     | Emits                                                             |
|-------------|-------------------------------------------------------------------|
| `bugbounty` | **Default.** PoC markers only — nothing that executes or degrades. |
| `pentest`   | Adds working RCE, reverse shells, XXE, config-upload execution.    |
| `ctf`       | Adds DoS (decompression bombs, pixel flood); VPN LHOST auto-detect. |

`pentest` and `ctf` require `-y` (or an interactive yes) to assert you are
authorized. You set the blast radius and the callbacks yourself:

```bash
# Real payloads, your listener, your command, a 256 MiB bomb ceiling:
upload-arsenal gen --target apache-php --profile pentest -y \
    --lhost 10.10.14.5 --lport 443 \
    --callback-host oob.example.com \
    --command 'id' \
    --bomb-size 256M
```

- `--lhost/--lport` — required before reverse shells are generated.
- `--callback-host` — baked into SSRF/OOB/XXE/Office payloads; without it they
  carry an `ATTACKER_HOST` placeholder and the run warns you to set it or
  `arm` them before sending.
- `--command` — the command/code the execution payloads run.
- `--bomb-size` / `--oversize` — you decide how big the DoS artifacts get.

## What it generates

- **Filter bypasses** — extension mangling (double, reverse, null-byte,
  `::$DATA`, case), Content-Type and MIME fuzzing, and a **printable magic
  prefix** (`GIF8`) that defeats content sniffers while keeping an executable
  extension.
- **The matrix** — the full extension × Content-Type × magic cross product as a
  `cases.json` plan that `send --matrix` replays against your captured request.
- **Server-config uploads** — `.htaccess`, `web.config` and `.user.ini` that
  turn an "images only" directory into code execution (each ships a harmless
  probe that proves the directory honours it first).
- **Filename injection** — names carrying XSS, SQLi, path traversal, Windows
  reserved names/8.3, and (active) shell command injection.
- **Stored XSS** — valid JPEGs with the payload in EXIF/COM metadata, plus
  HTML/XML/XHTML documents.
- **Polyglots** — PNG/GIF/JPEG/PDF files that are valid images *and* carry a
  payload.
- **SVG & XXE** — SVG XSS, SVG/standalone XXE (file read, `php://filter` source
  disclosure, OOB/blind), and **Office documents** (`.docx`/`.xlsx`) with
  external entities.
- **Out-of-band** — SVG/XML/PDF/HLS/ffconcat files that make the server call
  back to your listener.
- **DoS** — decompression bombs and pixel-flood images, tiny on disk and sized
  by `--bomb-size`.
- **Wordlists** — curated executable extensions per engine, an image-only
  Content-Type list, traversal prefixes and common upload-directory names.

Targets (`--target`): Apache/PHP, Nginx/PHP, IIS/ASP.NET, Tomcat/Java, Node,
ColdFusion, Perl/CGI, WordPress, and a broad `generic`.

## The send → listen → find loop

```bash
# Start the listener (and rewrite OOB payloads to point at it):
upload-arsenal listen -m suite --public-host 1.2.3.4 --arm        # or --ngrok

# Replay the suite through your captured request:
upload-arsenal send -m suite -r request.txt --risk safe

# Locate stored files and export anything for Burp Repeater / ffuf:
upload-arsenal find   -m suite -r request.txt
upload-arsenal export -m suite -r request.txt -o reqs/
```

`send` and `find` read the endpoint, headers and **session cookies/tokens**
straight from the raw `request.txt` you copied from Burp/Caido, so every
request carries exactly the session you captured. Route through a proxy with
`--proxy http://127.0.0.1:8080`.

## Development

```bash
pip install pytest
pytest
```

## License

GNU General Public License v3.0 — see `LICENSE`.
