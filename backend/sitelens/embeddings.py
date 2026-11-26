import hashlib
import importlib.util
import json
import os
import time
from functools import lru_cache
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import BoundedSemaphore, Lock
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .settings import ROOT


class EmbeddingUnavailable(RuntimeError):
    pass


_LOCK_BYTES = (ROOT / "config" / "embedding-lock.json").read_bytes()
_ARTIFACT = json.loads(_LOCK_BYTES)
MODEL_FINGERPRINT = hashlib.sha256(_LOCK_BYTES).hexdigest()
DIMENSIONS = _ARTIFACT["dimensions"]
MAX_TOKENS = _ARTIFACT["max_tokens"]
PASSAGE_MAX_TOKENS = _ARTIFACT["passage_max_tokens"]
_CHUNK_BYTES = 1024 * 1024
_SESSION_LOCK = Lock()
_VERIFY_LOCK = Lock()
_INFERENCE_SLOTS = BoundedSemaphore(2)


def _file_signature(path: Path) -> tuple[int, ...]:
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


@lru_cache(maxsize=30)
def _verify_file(path: Path, signature: tuple[int, ...], size: int, sha256: str):
    if signature[2] != size:
        raise EmbeddingUnavailable(f"Model artifact size mismatch: {path.name}")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != sha256 or _file_signature(path) != signature:
        raise EmbeddingUnavailable(f"Model artifact hash mismatch: {path.name}")


def _verify_model(model_dir: Path) -> tuple[tuple[int, ...], ...]:
    signatures = []
    try:
        # lru_cache alone can compute the same miss concurrently.
        with _VERIFY_LOCK:
            for name, expected in _ARTIFACT["files"].items():
                path = model_dir / name
                signature = _file_signature(path)
                _verify_file(path, signature, expected["bytes"], expected["sha256"])
                signatures.append(signature)
    except OSError as exc:
        raise EmbeddingUnavailable("Locked embedding artifacts are unavailable") from exc
    return tuple(signatures)


def model_available(model_dir: Path) -> bool:
    if any(importlib.util.find_spec(module) is None for module in ("numpy", "onnxruntime", "tokenizers")):
        return False
    try:
        _verify_model(model_dir.resolve())
    except EmbeddingUnavailable:
        return False
    return True


class _SecureRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != "https":
            raise EmbeddingUnavailable("Model download redirected to an insecure URL")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_model(model_dir: Path) -> dict:
    model_dir = Path(model_dir)
    base = f"https://huggingface.co/{_ARTIFACT['repository']}/resolve/{_ARTIFACT['revision']}/"
    deadline = time.monotonic() + 600
    opener = build_opener(_SecureRedirect())
    for name, expected in _ARTIFACT["files"].items():
        target = model_dir / name
        if target.exists():
            _verify_file(target, _file_signature(target), expected["bytes"], expected["sha256"])
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        request = Request(base + name + "?download=true", headers={"User-Agent": "SiteLens-model-build/1.0"})
        temporary = NamedTemporaryFile(dir=target.parent, prefix=target.name + ".", suffix=".part", delete=False)
        part = Path(temporary.name)
        try:
            digest = hashlib.sha256()
            size = 0
            with temporary:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise EmbeddingUnavailable("Model download deadline exceeded")
                with opener.open(request, timeout=min(remaining, 30)) as response:
                    while data := response.read1(_CHUNK_BYTES):
                        size += len(data)
                        if size > expected["bytes"] or time.monotonic() >= deadline:
                            raise EmbeddingUnavailable(f"Model download exceeded a limit: {name}")
                        digest.update(data)
                        temporary.write(data)
                if size != expected["bytes"] or digest.hexdigest() != expected["sha256"]:
                    raise EmbeddingUnavailable(f"Model download hash mismatch: {name}")
                temporary.flush()
                os.fsync(temporary.fileno())
            if target.exists():
                _verify_file(target, _file_signature(target), expected["bytes"], expected["sha256"])
            else:
                part.replace(target)
        finally:
            part.unlink(missing_ok=True)
    _verify_model(model_dir.resolve())
    return {"repository": _ARTIFACT["repository"], "revision": _ARTIFACT["revision"], "verified": True}


class _E5Embedder:
    def __init__(self, model_dir: Path):
        import numpy
        import onnxruntime
        from tokenizers import Tokenizer

        self.np = numpy
        self.tokenizer = Tokenizer.from_file(str(model_dir / _ARTIFACT["tokenizer"]))
        self.tokenizer.no_truncation()
        self.tokenizer.no_padding()
        self.pad_id = self.tokenizer.token_to_id("<pad>")
        if self.pad_id != 1:
            raise EmbeddingUnavailable("Locked tokenizer has an unexpected padding token")
        options = onnxruntime.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1
        self.session = onnxruntime.InferenceSession(
            str(model_dir / _ARTIFACT["model"]), sess_options=options, providers=["CPUExecutionProvider"]
        )
        self.input_names = {item.name for item in self.session.get_inputs()}

    def embed(self, texts: list[str], *, kind: str):
        if kind not in {"query", "passage"} or not texts:
            raise ValueError("Embedding requires a query or passage batch")
        if not _INFERENCE_SLOTS.acquire(timeout=1.5):
            raise EmbeddingUnavailable("Local E5 is busy")
        try:
            return self._infer(texts, kind=kind)
        finally:
            _INFERENCE_SLOTS.release()

    def _infer(self, texts: list[str], *, kind: str):
        try:
            encoded = self.tokenizer.encode_batch([f"{kind}: {text}" for text in texts])
            lengths = [len(item.ids) for item in encoded]
            longest = max(lengths)
            token_limit = PASSAGE_MAX_TOKENS if kind == "passage" else MAX_TOKENS
            if longest > token_limit:
                raise EmbeddingUnavailable(f"{kind.capitalize()} exceeds the {token_limit}-token limit")
            ids = self.np.full((len(texts), longest), self.pad_id, dtype=self.np.int64)
            mask = self.np.zeros_like(ids)
            for row, (item, length) in enumerate(zip(encoded, lengths, strict=True)):
                ids[row, :length] = item.ids
                mask[row, :length] = item.attention_mask
            feed = {"input_ids": ids, "attention_mask": mask}
            if "token_type_ids" in self.input_names:
                feed["token_type_ids"] = self.np.zeros_like(ids)
            hidden = self.session.run(None, feed)[0]
            weights = mask[..., None].astype(self.np.float32)
            pooled = (hidden * weights).sum(axis=1) / weights.sum(axis=1).clip(min=1)
            norms = self.np.linalg.norm(pooled, axis=1, keepdims=True)
            vectors = (pooled / norms.clip(min=1e-12)).astype("<f4")
        except Exception as exc:
            if isinstance(exc, EmbeddingUnavailable):
                raise
            raise EmbeddingUnavailable("Locked E5 inference failed") from exc
        if vectors.shape != (len(texts), DIMENSIONS) or not self.np.isfinite(vectors).all() or (norms < 1e-12).any():
            raise EmbeddingUnavailable("Locked E5 produced an invalid embedding")
        return vectors, lengths


@lru_cache(maxsize=1)
def _load_embedder(model_dir: Path, signatures: tuple[tuple[int, ...], ...]) -> _E5Embedder:
    try:
        model = _E5Embedder(model_dir)
        if _verify_model(model_dir) != signatures:
            raise EmbeddingUnavailable("Locked model artifacts changed during load")
    except Exception as exc:
        if isinstance(exc, EmbeddingUnavailable):
            raise
        raise EmbeddingUnavailable("Locked E5 CPU runtime is unavailable") from exc
    return model


def load_embedder(model_dir: Path) -> _E5Embedder:
    model_dir = model_dir.resolve()
    with _SESSION_LOCK:
        return _load_embedder(model_dir, _verify_model(model_dir))
