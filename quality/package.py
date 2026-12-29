"""Package the production UI, runtime sources and reproducibility files only."""
import hashlib
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED


def package():
    release = Path("reports")
    release.mkdir(exist_ok=True)
    archive = release/"wli-dfp.zip"
    files = [Path(name) for name in ("docs/phase5.md", "docs/phase4.md", "docs/phase3-closure.md", "docs/phase35.md", "docs/phase33.md", "docs/phase34.md", "README.md", "server.ts", "requirements.txt", "package.json",
                                     "bun.lock", "tsconfig.json", "dist/index.html")]
    for pattern in ("dist/assets/*.js", "dist/assets/*.css", "server/*.ts", "src/**/*.py",
                    "configs/*/*.yaml", "schemas/*.json", "tests/fixtures/phase1/synthetic-*.xml"):
        matches = sorted(Path().glob(pattern))
        if not matches:
            raise FileNotFoundError(pattern)
        files.extend(matches)
    with ZipFile(archive, "w", ZIP_DEFLATED) as z:
        for path in files:
            if path.resolve() != path.absolute():
                raise ValueError(f'Unexpected symbolic link {path}')
            z.write(path)
    with ZipFile(archive) as z:
        if z.testzip() is not None:
            raise ValueError("Archive verification failed")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (release/"SHA256SUMS").write_text(f"{digest}  {archive.name}\n")


if __name__ == "__main__":
    package()
