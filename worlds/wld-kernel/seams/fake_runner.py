import shutil, tempfile
from pathlib import Path

class IsolatedTempRepo:
    def __init__(self, source_root: Path):
        self.tmp = Path(tempfile.mkdtemp(prefix="wld-kernel-test-"))
        self.repo = self.tmp / "repo"
        shutil.copytree(source_root, self.repo, ignore=shutil.ignore_patterns(".wld", "verdicts", "traces", "__pycache__"))
    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
