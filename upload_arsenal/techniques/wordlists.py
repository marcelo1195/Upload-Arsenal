"""Curated wordlists shipped with the tool.

Deliberately curated, not exhaustive dumps: these are the values that actually
come back different on a real upload form, so a run finishes in minutes rather
than hours. They cover the three things a filter looks at (extension,
Content-Type, where the file lands) plus the traversal set.

Reference: the extension lists from PayloadsAllTheThings and the SecLists
Content-Type list, trimmed to what the "Blacklist Filters" and "Type Filters"
sections of the HTB File Upload Attacks module actually exercise.
"""
from __future__ import annotations

from ..core import register, Context, Artifact

EXTENSIONS = {
    "php": [
        "php", "php2", "php3", "php4", "php5", "php6", "php7", "php8",
        "pht", "phtm", "phtml", "phps", "phar", "phpt", "pgif", "inc",
        "shtml", "htaccess", "user.ini",
    ],
    "aspx": [
        "asp", "aspx", "ashx", "asmx", "asax", "ascx", "axd", "cer",
        "config", "cshtml", "vbhtml", "soap", "svc",
    ],
    "jsp": ["jsp", "jspx", "jspf", "jsw", "jsv", "jtml", "war", "action", "do"],
    "perl": ["pl", "pm", "cgi", "lib", "pgi"],
    "cfml": ["cfm", "cfml", "cfc", "dbm"],
    "python": ["py", "pyc", "pyo", "pyw", "wsgi"],
    "nodejs": ["js", "mjs", "cjs", "json", "ejs", "jade", "pug", "hbs"],
    "ruby": ["rb", "rbw", "erb", "rhtml", "ru"],
}

# Images only -- the subset that matters when the form says "images allowed".
IMAGE_CONTENT_TYPES = [
    "image/jpeg", "image/jpg", "image/pjpeg", "image/png", "image/x-png",
    "image/gif", "image/bmp", "image/x-ms-bmp", "image/webp", "image/tiff",
    "image/x-icon", "image/vnd.microsoft.icon", "image/svg+xml",
    "image/heic", "image/heif", "image/avif", "image/apng",
]

# Types worth trying when the filter is not image-specific.
OTHER_CONTENT_TYPES = [
    "application/octet-stream", "application/x-php", "application/php",
    "text/php", "text/plain", "text/html", "text/xml", "application/xml",
    "application/pdf", "application/zip", "multipart/form-data",
    "application/x-httpd-php", "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
]

TRAVERSAL = [
    "../", "..%2f", "..%252f", "....//", "..%c0%af", "..%5c", "..\\",
    "%2e%2e%2f", "%2e%2e/", ".%2e/", "..;/",
]

# Where uploaded files commonly land, for when the response hides the URL.
UPLOAD_DIRS = [
    "uploads", "upload", "files", "file", "media", "images", "img", "avatars",
    "avatar", "attachments", "attachment", "documents", "docs", "assets",
    "static", "public", "storage", "tmp", "temp", "data", "content",
    "user_uploads", "userfiles", "profile_images", "photos", "pictures",
    "wp-content/uploads", "sites/default/files", "static/uploads",
]


def _txt(rows: list[str]) -> str:
    return "\n".join(rows) + "\n"


@register("wordlists", category="wordlists", risk="safe",
          description="Curated extension, Content-Type, traversal and path lists.",
          reference="CWE-434")
def wordlists(ctx: Context):
    langs = set(ctx.langs()) or set(EXTENSIONS)
    for lang in sorted(langs):
        exts = EXTENSIONS.get(lang)
        if not exts:
            continue
        yield Artifact(
            relpath=f"wordlists/extensions_{lang}.txt",
            data=_txt([f".{e}" for e in exts]),
            technique="wordlists", category="wordlists", risk="safe",
            language=lang,
            description=f"{len(exts)} executable extensions for {lang}.",
            usage="Fuzz the extension in the multipart filename= field.",
            reference="CWE-434",
        )

    yield Artifact(
        relpath="wordlists/content_types_image.txt", data=_txt(IMAGE_CONTENT_TYPES),
        technique="wordlists", category="wordlists", risk="safe",
        description=f"{len(IMAGE_CONTENT_TYPES)} image Content-Type values.",
        usage="Use when the form says images only -- far shorter than the full list.",
        reference="CWE-434",
    )
    yield Artifact(
        relpath="wordlists/content_types_other.txt", data=_txt(OTHER_CONTENT_TYPES),
        technique="wordlists", category="wordlists", risk="safe",
        description=f"{len(OTHER_CONTENT_TYPES)} non-image Content-Type values.",
        usage="Use when the filter is not image-specific.",
        reference="CWE-434",
    )
    yield Artifact(
        relpath="wordlists/traversal.txt", data=_txt(TRAVERSAL),
        technique="wordlists", category="wordlists", risk="safe",
        description=f"{len(TRAVERSAL)} path-traversal prefixes.",
        usage="Prepend to the filename to try writing outside the upload dir.",
        reference="CWE-22",
    )
    yield Artifact(
        relpath="wordlists/upload_dirs.txt", data=_txt(UPLOAD_DIRS),
        technique="wordlists", category="wordlists", risk="safe",
        description=f"{len(UPLOAD_DIRS)} common upload directory names.",
        usage="Feed to `upload-arsenal find` or ffuf when the response hides "
              "where the file landed.",
        reference="CWE-434",
    )
