### Changed

- **iOS fast in-process `--trace` screenshots:** `DejaXCTestRunner` now serves raw PNG screenshots on `GET /screenshot` for `--trace` step capture (including across the warm driver daemon), avoiding `xcrun simctl io` subprocess overhead per traced step. `takeScreenshot`, `assertScreenshot`, `deja shots`, OCR, and failure evidence stay on `xcrun simctl io`, and trace captures validate full PNG decodability, exact viewport orientation, and timeout/simulator-lock boundaries with `simctl` fallback. (DEJA-147)
