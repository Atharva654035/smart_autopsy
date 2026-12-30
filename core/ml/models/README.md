# FiFTy models

The pretrained models are not part of Smart Autopsy and are never downloaded by
the application. Install them once, before an investigation:

```bash
python3 -m core.ml.install_models                         # downloads about 8 MB from GitHub
python3 -m core.ml.install_models --from ~/fifty          # offline, from a copy of the FiFTy repository
```

They are stored in `~/.local/share/smart_autopsy/fifty_models` (the real user's
home under `sudo`). The application looks for them, in this order, in:

1. the folder named by `SMART_AUTOPSY_FIFTY_MODELS`
2. `~/.local/share/smart_autopsy/fifty_models`
3. this folder
4. an installed `fifty` Python package

A file is used only if its SHA-256 matches:

| File | Block size | SHA-256 |
|---|---|---|
| `4096_1.h5` | 4096 | `c785d465c52d893b2da62f6f18664b98706035c2b89dff5392b8384c0d60935e` |
| `4096_1_lighter.h5` | 4096, faster | `b758320e1b58888f7d4e49234b96dc4d903ae3ddbfde5ce3d8d24e48ed099cdd` |
| `512_1.h5` | 512 | `ff9368d81ee27e136d29b60f397d12ddacf14aec2f51c6d2f3b186e249cbe61d` |
| `labels.json` | | `a08d2498841b25efab25d71d4e07f4b6dff7b9327292a1eb9e90d589840b4dc8` |

## Source and license

- FiFTy 1.0.0 by Govind Mittal, Pawel Korus and Nasir Memon,
  <https://github.com/mittalgovind/fifty>, commit `0d309084aea78ec1fe66ef3f03fb27d6c8d1032b`
- Paper: *FiFTy: Large-scale File Fragment Type Identification using Neural
  Networks*, <https://arxiv.org/abs/1908.06148>
- Copyright (c) 2019 New York University. The repository's LICENSE file is the
  Apache License 2.0, which is compatible with GPL-3.0. (Its `setup.py` says
  "MIT"; the LICENSE file is treated as authoritative.) The installer saves that
  license next to the models as `LICENSE.FiFTy`.

Smart Autopsy contains none of FiFTy's code or model files. It reads the
published weights and evaluates the same network layers itself.
