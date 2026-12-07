//! The tree option a Welcome is queued with: kept when it reads as exactly one.

use super::*;

/// Each representation is kept as it came; an empty option, a malformed one, or none keeps nothing. Revert check: keep
/// no option, and the full tree is lost.
#[test]
fn a_tree_option_is_kept_when_it_reads_as_one() {
    let full = [&[1u8][..], &[3], b"abc"].concat();
    for option in [full, vec![2, 1, b'u'], vec![3], vec![4]] {
        assert_eq!(
            kept_option(Some(&option)),
            Some(option.as_slice()),
            "PLANT-WELCOME-TREE-KEPT: option {option:?}"
        );
    }
    for option in [
        None,
        Some(&[][..]),
        Some(&[1u8, 9][..]),
        Some(&[7u8][..]),
        Some(&[4u8, 0][..]),
    ] {
        assert_eq!(kept_option(option), None, "{option:?}");
    }
}
