- **`oath add` and the app refuse SHA-512 where the key can't compute it.** A
  Nitrokey 3 stores such an account but answers "function not supported" when
  asked for its code. The same goes for a Solo 2, by its firmware source; a
  YubiKey needs firmware 4.3.1. Importing a file already skipped these.
  ([#345])
