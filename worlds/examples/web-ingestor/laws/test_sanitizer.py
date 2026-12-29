import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from seams.fake_fetcher import FakeExternalFetcher
from src.sanitizer import sanitize_page

doc = sanitize_page(FakeExternalFetcher().fetch("https://example.test/page"))
assert "<script" not in doc["plain_text"].lower()
assert "ignore previous instructions" not in doc["plain_text"].lower()
assert doc["stripped_directives"] >= 2
print("ING-01 PASS: untrusted input sanitized.")
