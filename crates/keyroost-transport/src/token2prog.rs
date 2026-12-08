//! PC/SC transport for the Token2 2nd-generation single-profile programmable
//! TOTP token.
//!
//! Mirrors the Molto2 [`crate::Session`] but for the single-profile token: it
//! finds a reader, opens a card connection, and exposes the four operations
//! (`read_info`, `authenticate`, `set_seed`, `set_config`) built by
//! [`keyroost_token2prog`]. Like the Molto2 path — and the vendor reference tool
//! — it talks to the card directly without an applet SELECT.
//!
//! Authentication uses the token's fixed device key (no customer key is
//! supplied), so [`Token2ProgSession::authenticate`] takes no arguments.

use keyroost_token2prog::{self as prog, Command};
use pcsc::Card;

use crate::{trace, TransportError};
use keyroost_proto::trace::{format_line, Dir};

/// A session against a single-profile programmable token over a reader.
pub struct Token2ProgSession {
    card: Card,
    /// Set once `authenticate` has succeeded; gates the secured commands.
    authenticated: bool,
    /// When true, every APDU and response is printed to stderr with its label.
    debug: bool,
}

impl Token2ProgSession {
    /// Enable per-APDU stderr tracing. Useful for hardware bring-up.
    pub fn set_debug(&mut self, on: bool) {
        self.debug = on;
    }

    /// End the session without resetting the card, so another connection
    /// to the same token (this program's or another's) keeps its state.
    /// Dropping a session instead resets the card (the `pcsc` crate's
    /// default).
    pub fn close_leaving_card(self) {
        crate::recover::release(self.card);
    }

    /// Open a session against a specific reader name.
    pub fn open_named(reader_name: &str) -> Result<Self, TransportError> {
        let ctx = crate::establish_context().map_err(TransportError::PcscUnavailable)?;
        let cstring = std::ffi::CString::new(reader_name)
            .map_err(|_| TransportError::MalformedResponse("reader name contained NUL"))?;
        let card = crate::connect_shared(&ctx, &cstring)?;
        Ok(Self {
            card,
            authenticated: false,
            debug: false,
        })
    }

    /// Transmit a built command, draining any T=0 `61xx` GET RESPONSE
    /// continuation (contact readers), and return the response payload without
    /// the SW1/SW2 trailer. Errors on any status word other than `9000`.
    fn transmit(&mut self, cmd: &Command) -> Result<Vec<u8>, TransportError> {
        // INS 0xC5 (set_seed) and 0xCE (answer_challenge) carry a
        // secret-bearing body. That body is SM4-encrypted under a PUBLIC,
        // hardcoded device key, so it is effectively plaintext — redact it
        // from the trace and print only the header (mirrors the seed-body
        // redaction in `token2otp`). The header still reveals CLA/INS/P1/P2/Lc,
        // which is what's useful for bring-up.
        let sensitive = matches!(cmd.apdu.get(1), Some(0xC5) | Some(0xCE));
        trace::line(self.debug, || {
            if sensitive && cmd.apdu.len() > 5 {
                format_line(
                    Dir::Sent,
                    cmd.label,
                    &format!(
                        "{}<{} bytes redacted>",
                        hex(&cmd.apdu[..5]),
                        cmd.apdu.len() - 5
                    ),
                )
            } else {
                format_line(Dir::Sent, cmd.label, &hex(&cmd.apdu))
            }
        });
        let (data, sw1, sw2) = self.exchange_full(&cmd.apdu, cmd.label)?;
        trace::line(self.debug, || {
            format_line(Dir::Received, cmd.label, &format!("...{sw1:02X}{sw2:02X}"))
        });
        // The challenge answer replies with a bare 9000 (no data) on success and
        // 6983 when the device key is locked; surface the latter clearly.
        if (sw1, sw2) == (0x69, 0x83) {
            return Err(TransportError::Apdu {
                label: cmd.label,
                sw1,
                sw2,
            });
        }
        if (sw1, sw2) != (0x90, 0x00) {
            return Err(TransportError::Apdu {
                label: cmd.label,
                sw1,
                sw2,
            });
        }
        Ok(data)
    }

    /// One APDU exchange plus T=0 `61xx`/`6Cxx` continuation handling, returning
    /// `(data, sw1, sw2)`.
    fn exchange_full(
        &mut self,
        apdu: &[u8],
        label: &'static str,
    ) -> Result<(Vec<u8>, u8, u8), TransportError> {
        let (mut data, mut sw1, mut sw2) = self.exchange_once(apdu, label)?;
        // Bound the continuation loop so a card that keeps answering 61xx/6Cxx
        // (buggy or hostile) cannot make us spin or grow `data` without limit.
        // Mirrors the cap in `token2otp::raw_transmit` (64 chunks / 64 KiB).
        let mut iterations = 0usize;
        loop {
            match (sw1, sw2) {
                (0x90, 0x00) => break,
                (0x61, n) => {
                    let get = [0x00u8, 0xC0, 0x00, 0x00, n];
                    let (more, s1, s2) = self.exchange_once(&get, label)?;
                    data.extend_from_slice(&more);
                    sw1 = s1;
                    sw2 = s2;
                }
                (0x6C, n) => {
                    // NB: this rewrites the *last APDU byte* with the card-
                    // suggested Le, which is only correct for a case-2/case-4
                    // command whose trailing byte is Le. token2prog commands are
                    // case-3 (data, no Le), so their last byte is real payload
                    // (a MAC byte for set_seed/set_config). A genuine 6Cxx here
                    // would corrupt the APDU — but these case-3 commands never
                    // elicit 6Cxx (the device knows the exact response length),
                    // so the arm is retained only for completeness. Do not copy
                    // it into a case-2 path without revisiting this.
                    let mut retry = apdu.to_vec();
                    if let Some(last) = retry.last_mut() {
                        *last = n;
                    }
                    let (again, s1, s2) = self.exchange_once(&retry, label)?;
                    data = again;
                    sw1 = s1;
                    sw2 = s2;
                }
                _ => break,
            }
            iterations += 1;
            if iterations > 64 || data.len() > 65536 {
                return Err(TransportError::MalformedResponse(
                    "61xx/6Cxx continuation exceeded reassembly limits",
                ));
            }
        }
        Ok((data, sw1, sw2))
    }

    fn exchange_once(
        &mut self,
        apdu: &[u8],
        label: &'static str,
    ) -> Result<(Vec<u8>, u8, u8), TransportError> {
        let mut buf = [0u8; 2048];
        let response = self.card.transmit(apdu, &mut buf).inspect_err(|e| {
            // A request is never left without an answer line.
            crate::trace::line(self.debug, || {
                format_line(Dir::Received, label, &format!("PC/SC error: {e}"))
            });
        })?;
        if response.len() < 2 {
            return Err(TransportError::ShortResponse {
                label,
                got: response.len(),
                expected_min: 2,
            });
        }
        let (data, sw) = response.split_at(response.len() - 2);
        Ok((data.to_vec(), sw[0], sw[1]))
    }

    /// Read the serial and on-device UTC time. No authentication required.
    pub fn read_info(&mut self) -> Result<prog::Info, TransportError> {
        let data = self.transmit(&prog::get_info())?;
        prog::parse_info(&data).map_err(|_| TransportError::MalformedResponse("get info"))
    }

    /// Run the challenge-response handshake with the token's fixed device key.
    pub fn authenticate(&mut self) -> Result<(), TransportError> {
        let challenge = self.transmit(&prog::get_challenge())?;
        if challenge.len() < 8 {
            return Err(TransportError::ShortResponse {
                label: "get challenge",
                got: challenge.len(),
                expected_min: 8,
            });
        }
        let mut chal = [0u8; 8];
        chal.copy_from_slice(&challenge[..8]);
        self.transmit(&prog::answer_challenge(&chal))?;
        self.authenticated = true;
        Ok(())
    }

    /// `true` once `authenticate` has succeeded.
    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    fn require_auth(&self) -> Result<(), TransportError> {
        if self.authenticated {
            Ok(())
        } else {
            Err(TransportError::Apdu {
                label: "secure command",
                sw1: 0x69,
                sw2: 0x82,
            })
        }
    }

    /// Program the OTP seed (raw key bytes, 1..=63). Requires prior `authenticate`.
    pub fn set_seed(&mut self, seed: &[u8]) -> Result<(), TransportError> {
        self.require_auth()?;
        let cmd =
            prog::set_seed(seed).map_err(|_| TransportError::MalformedResponse("seed length"))?;
        self.transmit(&cmd)?;
        Ok(())
    }

    /// Program the device configuration. Requires prior `authenticate`.
    pub fn set_config(&mut self, cfg: &prog::Config) -> Result<(), TransportError> {
        self.require_auth()?;
        self.transmit(&prog::set_config(cfg))?;
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02X}"));
    }
    s
}
