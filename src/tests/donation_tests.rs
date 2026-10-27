use crate::{currency, donation_score_delta};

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
fn eur_uses_the_ppp_basis() {
    // Default basis is ppp: 1 EUR = 1.43 USD = 1430 score.
    assert_eq!(currency::score_delta(1_000_000, "EUR", "ppp"), 1_430);
    // The same amount on the market FX basis is 1080.
    assert_eq!(currency::score_delta(1_000_000, "EUR", "fx"), 1_080);
}

#[test]
fn unknown_currency_falls_back_to_usd() {
    assert_eq!(currency::score_delta(1_000_000, "ZZZ", "ppp"), 1_000);
    assert_eq!(currency::score_delta(1_000_000, "", "ppp"), 1_000);
}

#[test]
fn donation_score_is_clamped_and_never_negative() {
    assert_eq!(donation_score_delta(0), 0);
    assert_eq!(donation_score_delta(-1_000_000), 0);
    assert_eq!(donation_score_delta(i64::MAX), i32::MAX);
    assert_eq!(currency::score_delta(i64::MAX, "EUR", "ppp"), i32::MAX);
}
