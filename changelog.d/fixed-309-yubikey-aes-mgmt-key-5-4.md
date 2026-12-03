- **PIV offers AES management keys only on YubiKey firmware 5.4 and newer.**
  keyroost offered them on every YubiKey, but Yubico documents them from
  firmware 5.4, so a YubiKey 4 or NEO, or a YubiKey 5 before 5.4, refused
  the change. These keys now get the same refusal as other keys that don't
  take AES, naming 3DES as the algorithm to pass instead. ([#309])
