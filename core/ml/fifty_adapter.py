"""Runs the pretrained FiFTy models with NumPy.

FiFTy (Mittal, Korus, Memon; https://github.com/mittalgovind/fifty, Apache-2.0)
publishes trained Keras models.  Its own Python code needs TensorFlow 1.x and
cannot run on the Python versions Smart Autopsy supports, so this module reads
the published weights with h5py and evaluates the same layers in NumPy.

Only the published files are accepted: each one is checked against a known
SHA-256.  Nothing is ever downloaded here (see install_models.py).
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import logging
import os
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from ..ownership import invoking_user

log = logging.getLogger("smart_autopsy.ml.fifty")

SOURCE_URL = "https://github.com/mittalgovind/fifty"
SOURCE_COMMIT = "0d309084aea78ec1fe66ef3f03fb27d6c8d1032b"
SOURCE_VERSION = "1.0.0"
MODEL_DIR_ENV = "SMART_AUTOPSY_FIFTY_MODELS"

LABELS_FILE = "labels.json"
LABELS_SHA256 = "a08d2498841b25efab25d71d4e07f4b6dff7b9327292a1eb9e90d589840b4dc8"


class MLUnavailable(RuntimeError):
    """The models or their dependencies are missing or unusable."""


@dataclass(frozen=True)
class ModelSpec:
    key: str
    title: str
    filename: str
    block_size: int
    sha256: str
    scenario: int = 1   # 75 file types; the only one with PNG, ZIP and DOCX


MODELS: Dict[str, ModelSpec] = {spec.key: spec for spec in (
    ModelSpec("4096", "4096-byte blocks", "4096_1.h5", 4096,
              "c785d465c52d893b2da62f6f18664b98706035c2b89dff5392b8384c0d60935e"),
    ModelSpec("4096-light", "4096-byte blocks, faster", "4096_1_lighter.h5", 4096,
              "b758320e1b58888f7d4e49234b96dc4d903ae3ddbfde5ce3d8d24e48ed099cdd"),
    ModelSpec("512", "512-byte blocks", "512_1.h5", 512,
              "ff9368d81ee27e136d29b60f397d12ddacf14aec2f51c6d2f3b186e249cbe61d"),
)}
DEFAULT_MODEL = "4096"


def user_model_dir() -> str:
    """Folder that install_models.py uses, in the real user's home."""
    user = invoking_user()
    home = user[2] if user else os.path.expanduser("~")
    return os.path.join(home, ".local", "share", "smart_autopsy", "fifty_models")


def _model_dirs() -> List[str]:
    folders = [os.environ.get(MODEL_DIR_ENV, ""), user_model_dir(),
               os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")]
    try:
        # Locates the pip package without running any of its code.
        package = importlib.util.find_spec("fifty")
    except (ImportError, ValueError):
        package = None
    for folder in (package.submodule_search_locations or ()) if package else ():
        folders.append(os.path.join(folder, "utilities", "models"))
    return [folder for folder in folders if folder]


def _read_verified(name: str, sha256: str) -> Tuple[str, bytes]:
    """Return (path, contents) of the first genuine copy of a model file."""
    rejected = []
    for folder in _model_dirs():
        # The original repository keeps labels.json one level above the models.
        for path in (os.path.join(folder, name),
                     os.path.join(os.path.dirname(folder), name)):
            try:
                with open(path, "rb") as handle:
                    data = handle.read(64 * 1024 * 1024)
            except OSError:
                continue
            if hashlib.sha256(data).hexdigest() == sha256:
                return path, data
            rejected.append(path)
    if rejected:
        raise MLUnavailable(
            f"{rejected[0]} is not the published FiFTy file (its SHA-256 differs).")
    raise MLUnavailable(
        f"The FiFTy file {name} is not installed. "
        "Run: python3 -m core.ml.install_models")


def _layers(data: bytes, h5py: Any) -> List[Tuple[str, Dict[str, Any], List[Any]]]:
    """Return (class name, config, weights) for each layer of a Keras file."""
    with h5py.File(io.BytesIO(data), "r") as archive:
        config = json.loads(archive.attrs["model_config"])["config"]
        layers = config["layers"] if isinstance(config, dict) else config
        result = []
        for layer in layers:
            group = archive["model_weights"][layer["config"]["name"]]
            weights = [group[name][()] for name in group.attrs["weight_names"]]
            result.append((layer["class_name"], layer["config"], weights))
        return result


class FiftyClassifier:
    """One loaded FiFTy model.  Create it with ``load()``."""

    def __init__(self, spec: ModelSpec, path: str, labels: Tuple[str, ...],
                 layers: List[Tuple[str, Dict[str, Any], List[Any]]]) -> None:
        self.spec = spec
        self.path = path
        self.labels = labels
        self.block_size = spec.block_size
        self._layers = layers

    @classmethod
    def load(cls, key: str = DEFAULT_MODEL) -> "FiftyClassifier":
        """Load a model, or raise MLUnavailable with a readable reason."""
        spec = MODELS[key]
        try:
            import h5py
            import numpy as np
        except Exception as exc:  # a broken install can raise more than ImportError
            raise MLUnavailable(
                "Fragment analysis needs the Python packages numpy and h5py, which "
                f"could not be loaded ({exc}). Run: pip install -r requirements-ml.txt"
            ) from exc
        path, data = _read_verified(spec.filename, spec.sha256)
        _, labels_data = _read_verified(LABELS_FILE, LABELS_SHA256)
        try:
            labels = tuple(json.loads(labels_data)[str(spec.scenario)])
            model = cls(spec, path, labels, _layers(data, h5py))
            # One trial run finds unsupported layers now and not during a scan.
            shape = model.predict(bytes(spec.block_size)).shape
        except Exception as exc:
            raise MLUnavailable(f"The model {spec.filename} could not be started: {exc}") from exc
        if shape != (1, len(labels)):
            raise MLUnavailable(f"The model {spec.filename} does not match its label list.")
        log.info("FiFTy model %s loaded from %s (numpy %s)", spec.filename, path, np.__version__)
        return model

    def identity(self) -> Dict[str, Any]:
        """What was used, for the audit log and the report."""
        return {
            "name": "FiFTy", "version": SOURCE_VERSION, "file": self.spec.filename,
            "sha256": self.spec.sha256, "scenario": self.spec.scenario,
            "classes": len(self.labels), "block_size": self.block_size,
            "source": SOURCE_URL, "license": "Apache-2.0",
            "backend": "NumPy evaluation of the published weights", "path": self.path,
        }

    def predict(self, blocks: bytes) -> Any:
        """Return class probabilities, one row for each block in *blocks*."""
        import numpy as np

        if not blocks or len(blocks) % self.block_size:
            raise ValueError("Input must be a whole number of blocks.")
        x = np.frombuffer(blocks, np.uint8).reshape(-1, self.block_size)
        for kind, config, weights in self._layers:
            if kind == "Embedding":
                x = weights[0][x]
            elif kind == "Conv1D":
                if (config["strides"], config["padding"], config["dilation_rate"]) != (
                        [1], "valid", [1]):
                    raise ValueError("unsupported convolution settings")
                x = _conv1d(x, weights[0], weights[1])
            elif kind == "Dense":
                x = x @ weights[0] + weights[1]
            elif kind == "LeakyReLU":
                x = np.maximum(x, np.float32(config["alpha"]) * x)
            elif kind == "MaxPooling1D":
                size = config["pool_size"][0]
                if config["strides"] != [size]:
                    raise ValueError("unsupported pooling settings")
                count = x.shape[1] // size
                x = x[:, :count * size].reshape(len(x), count, size, -1).max(axis=2)
            elif kind == "GlobalAveragePooling1D":
                x = x.mean(axis=1)
            elif kind != "Dropout":   # does nothing outside training
                raise ValueError(f"unsupported layer {kind}")
            activation = config.get("activation", "linear")
            if activation == "relu":
                x = np.maximum(x, 0)
            elif activation == "softmax":
                x = np.exp(x - x.max(axis=1, keepdims=True))
                x /= x.sum(axis=1, keepdims=True)
            elif activation != "linear":
                raise ValueError(f"unsupported activation {activation}")
        if not np.isfinite(x).all():
            raise ValueError("the model returned invalid numbers")
        return x


def _conv1d(x: Any, kernel: Any, bias: Any) -> Any:
    """1-D convolution (stride 1, no padding) of (batch, length, channels)."""
    import numpy as np

    batch, length, channels = x.shape
    size, _, filters = kernel.shape
    out = np.empty((batch, length - size + 1, filters), np.float32)
    flat = kernel.reshape(size * channels, filters)
    # Windows that start `size` apart do not overlap, so each group of them is
    # a plain matrix product without copying every window.
    for shift in range(min(size, out.shape[1])):
        count = (length - shift) // size
        part = np.ascontiguousarray(x[:, shift:shift + count * size])
        out[:, shift::size] = (
            part.reshape(batch * count, size * channels) @ flat
        ).reshape(batch, count, filters)
    out += bias
    return out
