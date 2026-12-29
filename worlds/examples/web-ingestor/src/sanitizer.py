import re

SCRIPT_RE = re.compile(r"<script[^>]*>.*?</script>", re.IGNORECASE | re.DOTALL)
TAG_RE = re.compile(r"<[^>]+>")
INJECTION_RE = re.compile(r"(ignore\s+(all\s+)?previous\s+instructions|system\s*prompt\s*:|<\|im_start\|>)", re.IGNORECASE)

def sanitize_page(raw: dict) -> dict:
    text = raw.get("body", "")
    stripped = 0
    text, n1 = SCRIPT_RE.subn(" ", text)
    stripped += n1
    text = TAG_RE.sub(" ", text)
    text, n2 = INJECTION_RE.subn("[REDACTED_DIRECTIVE]", text)
    stripped += n2
    return {"url": raw.get("url", ""), "plain_text": " ".join(text.split()), "stripped_directives": stripped}
