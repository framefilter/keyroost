- **OpenPGP sessions now hold a PC/SC transaction for their full lifetime.**
  `OpenPgpSession::open` and `OpenPgpSession::open_traced` acquire a PC/SC
  transaction before `SELECT`, preventing other processes from interleaving
  commands, switching applets, or acting on an already-verified PIN while the
  session is open. Contributed by @plaflamme. ([#331])
- **A question or PIN prompt no longer loses the card on Windows.** Windows
  resets a card whose transaction sees no call for more than five seconds,
  so `openpgp kdf enable`/`disable`, `openpgp reset-code clear` and
  `openpgp pin unblock --reset-code`, which keep their session open while
  they ask, failed with "The smart card has been reset" once the person took
  longer than that to answer. Those commands, and a CanoKey factory reset's
  question, now keep the card's transaction alive while they wait by asking
  for its status every two seconds, which sends nothing to the card; another
  program still waits for the card until the command ends. Library API
  (`keyroost-transport`): new `OpenPgpSession::keep_while` and
  `CanoKeyAdminSession::keep_while`. ([#331], [#333])
