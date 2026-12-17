- **OpenPGP sessions now hold a PC/SC transaction for their full lifetime.**
  `OpenPgpSession::open` and `OpenPgpSession::open_traced` acquire a PC/SC
  transaction before `SELECT`, preventing other processes from interleaving
  commands, switching applets, or acting on an already-verified PIN while the
  session is open. Contributed by @plaflamme. ([#331])
