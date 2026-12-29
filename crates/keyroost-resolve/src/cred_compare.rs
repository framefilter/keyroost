//! Comparing the resident credentials (passkeys) on two keys: which are on
//! only one of them. `keyroostctl fido credential compare` and the app's
//! "Compare with another key" share it, so both give the same answer.

use keyroost_ctap::cred_mgmt::CredentialManager;
use keyroost_ctap::transport::CtapTransport;
use keyroost_ctap::CtapError;

use crate::Device;

/// One resident credential as `fido credential compare` compares it: the
/// identity the two keys are matched on (relying-party ID and user handle)
/// plus the human labels for display. Credential IDs always differ between
/// keys, so they are not compared; one found on both sides means the same key
/// was read twice ([`same_key_read_twice`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareCred {
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_id: Vec<u8>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub credential_id: Vec<u8>,
}

/// The relying party keyroost's password vault credentials live under
/// (`keyroost_vault::RP_ID`). This crate doesn't depend on keyroost-vault,
/// so the value is repeated here rather than adding that edge for one string.
pub const VAULT_RP_ID: &str = "fido2-vault.token2";

/// The identity two credentials match on: the relying party plus the RP's
/// own user handle. The handle (not the login string) is what the RP keeps
/// stable when an account is registered on a second key.
#[derive(Clone, PartialEq, Eq, Hash)]
struct CompareKey<'a> {
    rp_id: &'a str,
    user: CompareUser<'a>,
}

/// Who a credential belongs to within its relying party.
#[derive(Clone, PartialEq, Eq, Hash)]
enum CompareUser<'a> {
    /// The RP's user handle: the WebAuthn account identity.
    Handle(&'a [u8]),
    /// A vault's name. Each vault credential's handle is `0x01`, 8 random
    /// bytes, then the name, so the same vault created on two keys never
    /// shares a handle; the name is what the two copies have in common.
    VaultName(String),
}

impl CompareCred {
    fn compare_key(&self) -> CompareKey<'_> {
        let vault_name = (self.rp_id == VAULT_RP_ID)
            .then(|| {
                // The name the handle carries, else the user name, as
                // keyroost's vault code reads it.
                keyroost_ctap::get_assertion::vault_name_from_user_id(&self.user_id)
                    .or_else(|| self.user_name.clone())
            })
            .flatten();
        CompareKey {
            rp_id: &self.rp_id,
            user: match vault_name {
                Some(name) => CompareUser::VaultName(name),
                None => CompareUser::Handle(&self.user_id),
            },
        }
    }
}

/// Two rows naming the same physical key: the same resolver id, or the same
/// USB HID path. A key is never compared with itself.
pub fn same_physical(a: &Device, b: &Device) -> bool {
    a.id == b.id || (a.hid_path.is_some() && a.hid_path == b.hid_path)
}

/// Whether both lists came from one physical key: every passkey has a
/// credential ID of its own (WebAuthn), so two keys don't share one. Catches
/// a key listed as two rows that [`same_physical`] can't join.
pub fn same_key_read_twice(a: &[CompareCred], b: &[CompareCred]) -> bool {
    a.iter()
        .filter(|c| !c.credential_id.is_empty())
        .any(|c| b.iter().any(|o| o.credential_id == c.credential_id))
}

/// Split `a` and `b` into (only on A, only on B, on both), each sorted by
/// relying-party ID then user name. A side holding the same identity twice
/// counts it once; for an identity on both keys the A side is shown.
pub fn compare_creds<'a>(
    a: &'a [CompareCred],
    b: &'a [CompareCred],
) -> (
    Vec<&'a CompareCred>,
    Vec<&'a CompareCred>,
    Vec<&'a CompareCred>,
) {
    use std::collections::{HashMap, HashSet};
    fn first_by_key<'c>(creds: &'c [CompareCred]) -> HashMap<CompareKey<'c>, &'c CompareCred> {
        let mut map = HashMap::new();
        for c in creds {
            map.entry(c.compare_key()).or_insert(c);
        }
        map
    }
    fn sort_group(group: &mut Vec<&CompareCred>) {
        group.sort_by(|x, y| {
            x.rp_id.cmp(&y.rp_id).then_with(|| {
                x.user_name
                    .as_deref()
                    .unwrap_or_default()
                    .cmp(y.user_name.as_deref().unwrap_or_default())
                    .then_with(|| x.user_id.cmp(&y.user_id))
            })
        });
    }
    let a_map = first_by_key(a);
    let b_map = first_by_key(b);
    let a_keys: HashSet<CompareKey<'_>> = a_map.keys().cloned().collect();
    let b_keys: HashSet<CompareKey<'_>> = b_map.keys().cloned().collect();
    let mut only_a: Vec<&CompareCred> = a_keys.difference(&b_keys).map(|k| a_map[k]).collect();
    let mut only_b: Vec<&CompareCred> = b_keys.difference(&a_keys).map(|k| b_map[k]).collect();
    let mut on_both: Vec<&CompareCred> = a_keys.intersection(&b_keys).map(|k| a_map[k]).collect();
    sort_group(&mut only_a);
    sort_group(&mut only_b);
    sort_group(&mut on_both);
    (only_a, only_b, on_both)
}

/// Read every resident credential on a key for the comparison. Returns the
/// readable credentials plus the count of relying parties skipped for a
/// malformed `rpIdHash`: their credentials can't be listed, so the comparison
/// carries the count instead of reading as complete. Any other failed read is
/// an error: a credential missing from one side would show as only on the
/// other.
pub fn read_credentials<D: CtapTransport>(
    mgr: &mut CredentialManager<'_, D>,
) -> Result<(Vec<CompareCred>, usize), CtapError> {
    let mut out = Vec::new();
    let mut unavailable = 0;
    for rp in mgr.list_relying_parties()? {
        let Some(hash) = rp.rp_id_hash else {
            unavailable += 1;
            continue;
        };
        for c in mgr.list_credentials(&hash)? {
            out.push(CompareCred {
                rp_id: rp.id.clone(),
                rp_name: rp.name.clone().filter(|n| !n.is_empty()),
                user_id: c.user.id.clone(),
                user_name: c.user.name.clone(),
                user_display_name: c.user.display_name.clone(),
                credential_id: c.credential_id.clone(),
            });
        }
    }
    Ok((out, unavailable))
}

/// One side of the unreadable-RP note: `None` when the side read clean, else
/// `"1 relying party on key A"` / `"2 relying parties on key B"`.
fn fmt_unavailable_side(count: usize, side: &str) -> Option<String> {
    if count == 0 {
        return None;
    }
    Some(format!(
        "{count} relying {} on key {side}",
        if count == 1 { "party" } else { "parties" },
    ))
}

/// The unreadable-RP pieces for both sides, in A-then-B order. Empty when
/// both keys read clean.
pub fn unavailable_parts(a: usize, b: usize) -> Vec<String> {
    [fmt_unavailable_side(a, "A"), fmt_unavailable_side(b, "B")]
        .into_iter()
        .flatten()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compare_cred(rp: &str, user_id: &[u8], name: Option<&str>) -> CompareCred {
        CompareCred {
            rp_id: rp.into(),
            rp_name: None,
            user_id: user_id.to_vec(),
            user_name: name.map(str::to_owned),
            user_display_name: None,
            credential_id: Vec::new(),
        }
    }

    #[test]
    fn credential_compare_matches_on_rp_id_and_user_handle() {
        // Same account, re-registered (and renamed) on the second key: the
        // login string differs, but the RP's user handle is stable, so the
        // credential counts as on both keys.
        let a = vec![
            compare_cred("github.com", b"uid-1", Some("alice@example.com")),
            compare_cred("github.com", b"uid-2", Some("bob")),
        ];
        let b = vec![
            compare_cred("github.com", b"uid-1", Some("alice-renamed@example.com")),
            compare_cred("gitlab.com", b"uid-2", Some("bob")),
        ];
        let (only_a, only_b, on_both) = compare_creds(&a, &b);
        assert_eq!(only_a, vec![&a[1]]);
        assert_eq!(only_b, vec![&b[1]]);
        // The A side is shown for a shared identity.
        assert_eq!(on_both, vec![&a[0]]);
    }

    /// A vault credential's user handle: `0x01`, 8 random bytes, the name.
    fn vault_handle(random: u8, name: &str) -> Vec<u8> {
        let mut h = vec![0x01];
        h.extend_from_slice(&[random; 8]);
        h.extend_from_slice(name.as_bytes());
        h
    }

    #[test]
    fn credential_compare_matches_vaults_by_name() {
        // The same vault on both keys: different random handle bytes, same
        // name, so it is on both.
        let a = vec![compare_cred(
            VAULT_RP_ID,
            &vault_handle(0x11, "Mail"),
            Some("Mail"),
        )];
        let b = vec![compare_cred(
            VAULT_RP_ID,
            &vault_handle(0x22, "Mail"),
            Some("Mail"),
        )];
        let (only_a, only_b, on_both) = compare_creds(&a, &b);
        assert!(only_a.is_empty() && only_b.is_empty());
        assert_eq!(on_both, vec![&a[0]]);
        // Different names are different vaults: one only on each side.
        let b = vec![compare_cred(
            VAULT_RP_ID,
            &vault_handle(0x22, "Bank"),
            Some("Bank"),
        )];
        let (only_a, only_b, on_both) = compare_creds(&a, &b);
        assert_eq!(only_a, vec![&a[0]]);
        assert_eq!(only_b, vec![&b[0]]);
        assert!(on_both.is_empty());
        // Any other relying party still matches on the handle alone.
        let a = vec![compare_cred(
            "example.com",
            &vault_handle(0x11, "x"),
            Some("x"),
        )];
        let b = vec![compare_cred(
            "example.com",
            &vault_handle(0x22, "x"),
            Some("x"),
        )];
        let (only_a, only_b, on_both) = compare_creds(&a, &b);
        assert_eq!((only_a.len(), only_b.len(), on_both.len()), (1, 1, 0));
    }

    #[test]
    fn one_key_read_twice_is_told_from_a_backup() {
        let with_id = |id: &[u8]| CompareCred {
            credential_id: id.to_vec(),
            ..compare_cred("x.example", b"u", Some("n"))
        };
        assert!(same_key_read_twice(&[with_id(b"1")], &[with_id(b"1")]));
        // The same account on a backup key: its own credential ID.
        assert!(!same_key_read_twice(&[with_id(b"1")], &[with_id(b"2")]));
        assert!(!same_key_read_twice(&[with_id(b"")], &[with_id(b"")]));
        assert!(!same_key_read_twice(&[], &[]));
    }

    #[test]
    fn credential_compare_groups_are_sorted_for_scanning() {
        let a = vec![
            compare_cred("z.example", b"u2", Some("x")),
            compare_cred("a.example", b"u2", Some("x")),
            compare_cred("a.example", b"u1", Some("x")),
        ];
        let (only_a, only_b, on_both) = compare_creds(&a, &[]);
        assert!(only_b.is_empty() && on_both.is_empty());
        assert_eq!(
            only_a
                .iter()
                .map(|c| (c.rp_id.as_str(), c.user_id.as_slice()))
                .collect::<Vec<_>>(),
            vec![
                ("a.example", b"u1".as_slice()),
                ("a.example", b"u2".as_slice()),
                ("z.example", b"u2".as_slice()),
            ]
        );
    }

    #[test]
    fn credential_compare_empty_sides_count_once() {
        // A duplicated identity on one side (re-registration leftovers)
        // counts as one entry, not two.
        let a = vec![
            compare_cred("x.example", b"u", Some("n")),
            compare_cred("x.example", b"u", Some("n")),
        ];
        let (only_a, only_b, on_both) = compare_creds(&a, &a);
        assert!(only_a.is_empty() && only_b.is_empty());
        assert_eq!(on_both.len(), 1);
        let (only_a, only_b, on_both) = compare_creds(&[], &[]);
        assert!(only_a.is_empty() && only_b.is_empty() && on_both.is_empty());
    }

    #[test]
    fn credential_compare_unavailable_parts_name_each_side_once() {
        assert!(unavailable_parts(0, 0).is_empty());
        assert_eq!(
            unavailable_parts(1, 0),
            vec!["1 relying party on key A".to_string()]
        );
        assert_eq!(
            unavailable_parts(0, 2),
            vec!["2 relying parties on key B".to_string()]
        );
        assert_eq!(
            unavailable_parts(1, 2),
            vec![
                "1 relying party on key A".to_string(),
                "2 relying parties on key B".to_string(),
            ]
        );
    }
}
