- **Scanning a QR code fills in the whole Authenticator account.** The app's
  Scan QR kept only the service name, cut to 12 characters, so a second account
  of the same service could replace the first one. It also saved every code as
  SHA-1 with 6 digits, which made an account that uses anything else show wrong
  codes. The New credential form now has Algorithm and Digits, and a scan fills
  them in along with the service, account and period. ([#0000])
