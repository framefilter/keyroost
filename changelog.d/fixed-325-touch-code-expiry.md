- **Codes read with a touch run out on time in the On-device OTP and
  Feitian OTP tabs.** An On-device OTP code read with "Read code" stayed on
  screen with no countdown long after it stopped working. Both tabs now
  read a touch code the way the Authenticator tab does: 10 seconds ahead,
  shown in gray with "wait" when that lands in the next time window, with
  a countdown to the end of its own window, after which "Read code" comes
  back. A code with a period under 30 seconds is read a third of its
  period ahead at most, so it is never two windows ahead. If the touch
  comes after the code's window ended, the On-device OTP and Authenticator
  tabs now say so, as the Feitian OTP tab does, instead of dropping the
  code unseen. The On-device OTP list's own refresh at the end of a window
  is no longer skipped when another read is running at that moment.
  ([#325])
- **A code past its time window no longer looks fresh.** When the Token2 or
  Authenticator list couldn't be read again right away, because another
  account's read was waiting for a touch, its old codes stayed on screen
  with the next window's full countdown. They now turn gray at "0s" until
  the new codes are read. ([#325])
- Library API (`keyroost-transport`): new
  `FeitianOtpSession::calculate_totp_in_window`, which reads a code for a
  given time, a later window included, and refuses one whose window ended
  while the key waited for the touch. ([#325])
