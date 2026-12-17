//! A ceremony needs every recipient in every round: dropping any single
//! message stops every member and the verifier from producing an output.

use super::relay::*;
use super::*;

fn drop_and_check(t: u16, n: u16, tag: u8) {
    let f = genesis_fixture(t, n, tag);
    for round in 1..=DKG_ROUNDS {
        for who in 1..=n {
            let r = run(
                &f,
                u64::from(round) * 16 + u64::from(who),
                &mut |_, r, out| {
                    if r == round {
                        out.retain(|m| sender(m) != idx(who));
                    }
                },
            );
            for i in 1..=n {
                let expected = if i == who {
                    Error::OwnMessageOmitted
                } else {
                    Error::InsufficientQualified
                };
                assert_eq!(
                    r.error_of(i),
                    Some(expected),
                    "round {round}, dropped {who}, member {i}"
                );
            }
            if round == DKG_ROUNDS {
                assert_eq!(r.verify(&f), Err(Error::InsufficientQualified));
            }
        }
    }
}

#[test]
fn dropping_any_single_message_stops_every_output_2_of_3() {
    drop_and_check(2, 3, 0x60);
}

#[test]
#[cfg_attr(debug_assertions, ignore = "release-only")]
fn dropping_any_single_message_stops_every_output_3_of_4() {
    drop_and_check(3, 4, 0x61);
}

#[test]
fn duplicated_messages_stop_every_output() {
    let f = genesis_fixture(2, 3, 0x62);
    for round in 1..=DKG_ROUNDS {
        let r = run(&f, u64::from(round), &mut |_, r, out| {
            if r == round {
                let first = out[0].clone();
                out.push(first);
            }
        });
        for i in 1..=3usize {
            assert!(r.outcomes[i - 1].is_err(), "round {round}, member {i}");
        }
        if round == DKG_ROUNDS {
            assert!(r.verify(&f).is_err());
        }
    }
}
