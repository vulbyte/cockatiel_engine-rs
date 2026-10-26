use crate::donation_score_delta;

#[test]
fn one_currency_unit_is_1000_score() {
    // YouTube reports USD in micros: $1.00 = 1_000_000 micros.
    assert_eq!(donation_score_delta(1_000_000), 1_000);
    assert_eq!(donation_score_delta(5_000_000), 5_000);
    // Twitch bits encode 1 bit = $0.01 = 10_000 micros.
    assert_eq!(donation_score_delta(10_000), 10);
    assert_eq!(donation_score_delta(100 * 10_000), 1_000);
}

#[test]
fn donation_score_is_clamped_and_never_negative() {
    assert_eq!(donation_score_delta(0), 0);
    assert_eq!(donation_score_delta(-1_000_000), 0);
    assert_eq!(donation_score_delta(i64::MAX), i32::MAX);
}
