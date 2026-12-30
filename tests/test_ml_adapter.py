"""FiFTy adapter: loading, missing parts, and correctness of the calculation."""

from __future__ import annotations

import io
import json
import os
import random
import unittest
from unittest import mock

from core.ml import fifty_adapter, install_models
from core.ml.fifty_adapter import MODELS, FiftyClassifier, MLUnavailable, ModelSpec
from tests.ml_fixtures import TempDir, noise

try:
    import h5py
    import numpy as np
except ImportError:
    np = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _installed() -> bool:
    try:
        FiftyClassifier.load("4096-light")
        return True
    except MLUnavailable:
        return False


def _tiny_model(block: int, classes: int = 3) -> bytes:
    """A small file in the same format, with the same kinds of layers."""
    rng = np.random.default_rng(0)
    layers = [
        ("Embedding", {"name": "e"}, [(256, 4)]),
        ("Conv1D", {"name": "c", "strides": [1], "padding": "valid", "dilation_rate": [1],
                    "activation": "linear"}, [(5, 4, 6), (6,)]),
        ("LeakyReLU", {"name": "l", "alpha": 0.3}, []),
        ("MaxPooling1D", {"name": "m", "pool_size": [4], "strides": [4]}, []),
        ("GlobalAveragePooling1D", {"name": "g"}, []),
        ("Dropout", {"name": "d", "rate": 0.1}, []),
        ("Dense", {"name": "o", "activation": "softmax"}, [(6, classes), (classes,)]),
    ]
    out = io.BytesIO()
    with h5py.File(out, "w") as archive:
        archive.attrs["model_config"] = json.dumps({"config": [
            {"class_name": kind, "config": config} for kind, config, _ in layers]})
        for _, config, shapes in layers:
            group = archive.create_group("model_weights/" + config["name"])
            names = [f"w{n}" for n in range(len(shapes))]
            for name, shape in zip(names, shapes):
                group[name] = rng.normal(size=shape).astype(np.float32)
            group.attrs["weight_names"] = names
    return out.getvalue()


class TestUnavailable(unittest.TestCase):
    def setUp(self):
        self.folder = TempDir(self)
        patcher = mock.patch.object(fifty_adapter, "_model_dirs", return_value=[self.folder.path])
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_missing_packages(self):
        for name in ("h5py", "numpy"):
            with mock.patch.dict("sys.modules", {name: None}):
                with self.assertRaisesRegex(MLUnavailable, "requirements-ml.txt"):
                    FiftyClassifier.load()

    @unittest.skipIf(np is None, "numpy and h5py are not installed")
    def test_missing_model(self):
        with self.assertRaisesRegex(MLUnavailable, "not installed.*install_models"):
            FiftyClassifier.load()

    @unittest.skipIf(np is None, "numpy and h5py are not installed")
    def test_changed_model_is_refused(self):
        self.folder.file(MODELS["4096"].filename, b"something else")
        with self.assertRaisesRegex(MLUnavailable, "SHA-256 differs"):
            FiftyClassifier.load()

    @unittest.skipIf(np is None, "numpy and h5py are not installed")
    def test_unusable_model(self):
        with mock.patch.object(fifty_adapter, "_read_verified", return_value=("x.h5", b"{}")):
            with self.assertRaisesRegex(MLUnavailable, "could not be started"):
                FiftyClassifier.load()

    def test_loading_never_uses_the_network(self):
        with mock.patch("urllib.request.urlopen") as opened, self.assertRaises(MLUnavailable):
            FiftyClassifier.load()
        opened.assert_not_called()

    def test_importing_the_application_does_not_load_the_ml_packages(self):
        import subprocess
        import sys

        code = ("import sys, core.ml.pipeline, core.report\n"
                "sys.exit(any(name in sys.modules for name in "
                "('numpy', 'h5py', 'tensorflow', 'keras')))")
        self.assertEqual(subprocess.run([sys.executable, "-c", code], cwd=ROOT).returncode, 0)


@unittest.skipIf(np is None, "numpy and h5py are not installed")
class TestCalculation(unittest.TestCase):
    def test_both_block_sizes(self):
        for block in (512, 4096):
            data = _tiny_model(block)
            labels = json.dumps({"1": ["a", "b", "c"]}).encode()
            with mock.patch.object(fifty_adapter, "_read_verified",
                                   side_effect=[("m.h5", data), ("labels.json", labels)]), \
                    mock.patch.dict(MODELS, {"tiny": ModelSpec("tiny", "", "m.h5", block, "")}):
                model = FiftyClassifier.load("tiny")
            blocks = noise(3 * block, 1)
            scores = model.predict(blocks)
            self.assertEqual(scores.shape, (3, 3))
            np.testing.assert_allclose(scores.sum(axis=1), 1, rtol=1e-5)
            # Each row depends only on its own block.
            np.testing.assert_allclose(model.predict(blocks[block:2 * block])[0], scores[1],
                                       rtol=1e-5)
            for wrong in (b"", blocks[:-1]):
                with self.assertRaises(ValueError):
                    model.predict(wrong)

    def test_convolution_matches_its_definition(self):
        rng = np.random.default_rng(1)
        x, kernel, bias = rng.normal(size=(2, 23, 3)), rng.normal(size=(7, 3, 4)), rng.normal(size=4)
        expected = np.array([[[(x[b, i:i + 7] * kernel[:, :, f]).sum() + bias[f] for f in range(4)]
                              for i in range(17)] for b in range(2)])
        np.testing.assert_allclose(
            fifty_adapter._conv1d(x.astype(np.float32), kernel.astype(np.float32), bias),
            expected, rtol=1e-4, atol=1e-5)


@unittest.skipUnless(np is not None and _installed(), "the FiFTy models are not installed")
class TestPublishedModels(unittest.TestCase):
    # Best three labels for the start of the GPL text and for a random block,
    # calculated from the same weights with TensorFlow/Keras.
    REFERENCE = {
        "4096": (("md", 0.9998, "tex", 0.0001, "dng", 0.0),
                 ("heic", 0.1482, "7z", 0.1224, "exe", 0.0993)),
        "4096-light": (("md", 0.8212, "txt", 0.1362, "tex", 0.0426),
                       ("xz", 0.1413, "7z", 0.1311, "heic", 0.1222)),
        "512": (("txt", 0.5098, "md", 0.4595, "tex", 0.0287),
                ("bz2", 0.1073, "heic", 0.105, "7z", 0.0729)),
    }

    def test_results_match_tensorflow(self):
        with open(os.path.join(ROOT, "LICENSE"), "rb") as handle:
            text = handle.read().replace(b"\r\n", b"\n")
        for key, reference in self.REFERENCE.items():
            model = FiftyClassifier.load(key)
            block = model.block_size
            scores = model.predict(text[:block] + random.Random(7).randbytes(block))
            for row, expected in zip(scores, reference):
                best = (-row).argsort()[:3]
                self.assertEqual([model.labels[n] for n in best], list(expected[::2]), key)
                np.testing.assert_allclose(row[best], expected[1::2], atol=2e-4)


class TestInstaller(unittest.TestCase):
    def test_files_are_verified_before_they_are_installed(self):
        source, target = TempDir(self), TempDir(self)
        os.makedirs(os.path.join(source.path, "fifty", "utilities", "models"))
        source.file("LICENSE", b"not the license")
        with mock.patch("sys.stderr", io.StringIO()) as output:
            self.assertEqual(install_models.main(
                ["--from", source.path, "--dest", target.path]), 1)
        self.assertIn("does not match", output.getvalue())
        self.assertEqual(os.listdir(target.path), [])


if __name__ == "__main__":
    unittest.main()
