- **PIV shows the serial of a YubiKey 4 or NEO.** Their PIV applet
  predates Yubico's serial request (firmware 5), so `piv info` and the
  app's PIV tab had no serial for them. keyroost now reads it from the
  key's OTP applet, as Yubico's own tools do for these keys; a YubiKey 5
  still answers over PIV and never reaches the OTP applet. Checked on a
  YubiKey 4 (firmware 4.3.7). Contributed by @plaflamme. ([#306])
