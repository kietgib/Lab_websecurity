from pathlib import Path
from flask import Flask, request, send_file, abort, render_template
import re

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
SECRET_DIR = BASE_DIR / "lab-secret"

UPLOAD_DIR.mkdir(exist_ok=True)
SECRET_DIR.mkdir(exist_ok=True)



ALLOWED_FILES = {
    "public.txt"
}

FILE_ID_MAP = {
    "public-001": UPLOAD_DIR / "public.txt"
}


# FIX 4: REJECT PATH TRAVERSAL SEQUENCES
def is_unsafe_filename(filename):
    if not filename or "\x00" in filename:
        return True

    # Normalize separators for checking
    normalized = filename.replace("\\", "/")

    # Reject absolute paths and Windows drive paths
    if normalized.startswith("/"):
        return True

    if re.match(r"^[a-zA-Z]:", filename):
        return True

    if ".." in normalized.split("/"):
        return True

    return False


# FIX 1: RESOLVE AND VALIDATE ABSOLUTE PATH
def validate_file_path(filename):
    if is_unsafe_filename(filename):
        abort(400, description="Invalid filename")

    root = UPLOAD_DIR.resolve()
    target = (root / filename).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        abort(403, description="Path Traversal blocked")

    if not target.is_file():
        abort(404, description="File not found")

    return target


@app.get("/download")
def vulnerable_download():
    filename = request.args.get("file")

    if not filename:
        abort(400)

    # Intentionally vulnerable for local lab testing
    target = (UPLOAD_DIR / filename).resolve()

    print("[VULNERABLE - QUERY PARAMETER]")
    print("FILENAME:", filename)
    print("TARGET:", target)

    return send_file(target, as_attachment=True)


@app.get("/safe-download")
def safe_download():
    filename = request.args.get("file")

    if not filename:
        abort(400)

    target = validate_file_path(filename)

    print("VALIDATED TARGET:", target)

    return send_file(target, as_attachment=True)


@app.get("/allowlist-download")
def allowlist_download():
    filename = request.args.get("file")

    if not filename:
        abort(400)

    # Only allow predefined filenames
    if filename not in ALLOWED_FILES:
        abort(404, description="File not allowed")

    target = validate_file_path(filename)

    print("[FIX 2 - ALLOWLIST]")
    print("FILE:", filename)

    return send_file(target, as_attachment=True)


@app.get("/files-by-id/<file_id>")
def download_by_id(file_id):
    # Look up the actual file path internally
    actual_path = FILE_ID_MAP.get(file_id)

    if actual_path is None:
        abort(404, description="Unknown file ID")

    # Validate the server-side mapped path as well
    root = UPLOAD_DIR.resolve()
    target = Path(actual_path).resolve()

    try:
        target.relative_to(root)
    except ValueError:
        abort(403, description="Invalid file mapping")

    if not target.is_file():
        abort(404)

    print("[FIX 3 - FILE ID]")
    print("FILE ID:", file_id)
    print("TARGET:", target)

    return send_file(target, as_attachment=True)



def list_directory_files(directory):
    """Return sorted regular filenames inside a lab directory."""
    if not directory.is_dir():
        return []
    return sorted(p.name for p in directory.iterdir() if p.is_file())


@app.get("/")
def index():
    return render_template(
        "index.html",
        public_files=list_directory_files(UPLOAD_DIR),
        secret_files=list_directory_files(SECRET_DIR),
        allowed_files=sorted(ALLOWED_FILES),
        file_ids=sorted(FILE_ID_MAP.keys()),
    )

if __name__ == "__main__":

    (UPLOAD_DIR / "public.txt").write_text(
        "This is a public file.",
        encoding="utf-8"
    )

    (SECRET_DIR / "secret.txt").write_text(
        "This is a secret file for local lab testing.",
        encoding="utf-8"
    )

    print("Path Traversal Lab")
    print("URL: http://127.0.0.1:5000")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
