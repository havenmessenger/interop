//! The `app_components` value's codec, and the two checks a strict client makes with it.

use super::*;

/// A list encodes in ascending order without repeats behind its length, and reads back; one longer than 63 bytes takes
/// the two-byte length form. A value whose length does not match its body, or is odd, does not read.
#[test]
fn a_component_list_reads_back_as_written() {
    let value = encode_component_ids(&[0x0027, 0x0022, 0x0025, 0x0022]);
    assert_eq!(value, [6, 0x00, 0x22, 0x00, 0x25, 0x00, 0x27]);
    assert_eq!(
        decode_component_ids(&value),
        Some(vec![0x0022, 0x0025, 0x0027])
    );
    let many: Vec<u16> = (0x0100..0x0130).collect();
    let long = encode_component_ids(&many);
    assert_eq!(long[0] >> 6, 1);
    assert_eq!(decode_component_ids(&long), Some(many));
    assert_eq!(decode_component_ids(&[4, 0x00, 0x22]), None);
    assert_eq!(decode_component_ids(&[3, 0x00, 0x22, 0x00]), None);
    assert_eq!(decode_component_ids(&[]), None);
}

/// A GroupContext is valid when `app_components` lists every component it holds state for, other than itself and
/// `safe_aad`; one that leaves a component out, or has no `app_components`, names it. Revert check: skip the dictionary
/// walk, and the unlisted component passes.
#[test]
fn a_group_context_names_every_component_it_holds() {
    let dictionary = [APP_COMPONENTS, 0x0022, 0x0024, 0x0025, 0x0027];
    let named = encode_component_ids(&[0x0022, 0x0024, 0x0025, 0x0027]);
    assert!(unnamed_components(&dictionary, Some(&named)).is_empty());
    let short = encode_component_ids(&[0x0022, 0x0025]);
    assert_eq!(
        unnamed_components(&dictionary, Some(&short)),
        [0x0024, 0x0027],
        "PLANT-APP-COMPONENTS-UNNAMED: an unlisted component passed"
    );
    assert_eq!(
        unnamed_components(&dictionary[1..], None),
        [0x0022, 0x0024, 0x0025, 0x0027]
    );
    assert!(unnamed_components(
        &[APP_COMPONENTS, SAFE_AAD],
        Some(&encode_component_ids(&[]))
    )
    .is_empty());
}

/// A leaf supports a group when it lists every component the group requires; one that lists fewer, or none, names what
/// it lacks.
#[test]
fn a_leaf_lists_every_component_its_group_requires() {
    let required = encode_component_ids(&[0x0022, 0x0024, 0x0025, 0x0027]);
    let all = encode_component_ids(&[0x0022, 0x0023, 0x0024, 0x0025, 0x0027, 0xff01]);
    assert!(unsupported_components(Some(&required), Some(&all)).is_empty());
    let some = encode_component_ids(&[0x0022]);
    assert_eq!(
        unsupported_components(Some(&required), Some(&some)),
        [0x0024, 0x0025, 0x0027]
    );
    assert_eq!(unsupported_components(Some(&required), None).len(), 4);
    assert!(unsupported_components(None, None).is_empty());
}
