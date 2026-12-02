use swig_state::tail::rent_claimer_validation::{entry, read, replace, RentClaimerValidation};
use swig_state::tail::{active_sub_account_count, rent_claimer, validate_strict, SavedTail};

#[test]
fn frozen_wire_bytes_and_in_place_finalization_preserve_other_tail_entries() {
    let candidate = RentClaimerValidation {
        recipient: [7; 32],
        next_sub_account_id: 0x01020304,
    };
    let bytes = entry(&candidate);
    let mut expected = [7; 40];
    expected[..8].copy_from_slice(&[5, 1, 32, 0, 4, 3, 2, 1]);
    assert_eq!(bytes, expected);
    let count = active_sub_account_count::entry(3);
    let mut tail = [count.as_slice(), bytes.as_slice()].concat();
    assert_eq!(read(&tail).unwrap(), Some(candidate));
    assert!(rent_claimer::read_strict(&tail).unwrap().is_none());
    // Role changes preserve the pending candidate just like other tail kinds.
    let saved = SavedTail::take(&tail).unwrap();
    let mut relocated = vec![0; tail.len()];
    saved.restore(&mut relocated).unwrap();
    assert_eq!(tail, relocated);
    assert!(replace(&mut tail, &rent_claimer::entry(&candidate.recipient)).unwrap());
    assert_eq!(&tail[..count.len()], &count);
    assert_eq!(
        rent_claimer::read_strict(&tail).unwrap(),
        Some(&candidate.recipient)
    );
    assert!(read(&tail).unwrap().is_none());
}

#[test]
fn rejects_malformed_or_conflicting_progress() {
    let bytes = entry(&RentClaimerValidation {
        recipient: [9; 32],
        next_sub_account_id: 16,
    });
    for offset in [0, 1, 2, 3] {
        let mut bad = bytes;
        bad[offset] = 255;
        assert!(validate_strict(&bad).is_err());
    }
    for length in 0..bytes.len() {
        if length > 0 {
            assert!(validate_strict(&bytes[..length]).is_err());
        }
    }
    let final_entry = rent_claimer::entry(&[9; 32]);
    for tail in [
        [bytes.as_slice(), bytes.as_slice()].concat(),
        [bytes.as_slice(), final_entry.as_slice()].concat(),
        [final_entry.as_slice(), bytes.as_slice()].concat(),
    ] {
        assert!(validate_strict(&tail).is_err());
    }
}
