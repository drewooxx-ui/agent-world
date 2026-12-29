import hashlib

class FrameEngine:
    def __init__(self):
        self._cache = {}

    def prepare_frame(self, clip_id: str, content_bytes: bytes) -> dict:
        digest = hashlib.sha256(content_bytes).hexdigest()
        key = (clip_id, digest)
        if key in self._cache:
            return {"clip_id": clip_id, "digest": digest, "cache_hit": True}
        frame = {"clip_id": clip_id, "digest": digest, "cache_hit": False}
        self._cache[key] = frame
        return frame
