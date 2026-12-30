- **`oath add` and the app refuse SHA-512 where the key can't compute it.** By
  their firmware source, a Solo 2 and a Nitrokey 3 store such an account but
  can't compute its codes; a YubiKey needs firmware 4.3.1. Importing a file
  already skipped these. ([#0000])
