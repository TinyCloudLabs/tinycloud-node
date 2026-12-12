//! Replicated secret-sharing subset combinatorics.
//!
//! For a shape `(t, n)` the subset family is every `U ⊆ {1..n}` with
//! `|U| = n - t + 1`, listed in ascending bitmask order. Any `t` members meet
//! every subset, so an active set of size `t` jointly holds every subset
//! secret. The leader of a subset is its lowest member.

use crate::error::Error;
use crate::ids::{MemberIndex, SubsetMask, Threshold, MAX_MEMBERS};

/// All subsets of size `n - t + 1` in ascending bitmask order.
pub fn subsets_for(threshold: Threshold) -> Vec<SubsetMask> {
    let size = u32::from(threshold.subset_size());
    (1u8..=threshold.full_mask())
        .filter(|mask| mask.count_ones() == size)
        .filter_map(|mask| SubsetMask::new(mask).ok())
        .collect()
}

/// The leader `min(U)` of a subset.
pub fn leader_of(mask: SubsetMask) -> Result<MemberIndex, Error> {
    let low = u16::try_from(mask.get().trailing_zeros()).map_err(|_| Error::InvalidSubsetMask)?;
    MemberIndex::new(low.saturating_add(1))
}

/// Subsets held by `member`, in ascending bitmask order.
pub fn subsets_containing(member: MemberIndex, threshold: Threshold) -> Vec<SubsetMask> {
    subsets_for(threshold)
        .into_iter()
        .filter(|mask| mask.contains(member))
        .collect()
}

/// Validate an active-signer mask: exactly `t` members, all within `1..=n`.
pub fn check_active_mask(active: SubsetMask, threshold: Threshold) -> Result<(), Error> {
    if !active.within(threshold.n()) || active.len() != u32::from(threshold.t()) {
        return Err(Error::InvalidSubsetMask);
    }
    Ok(())
}

/// The subsets whose secrets `member` contributes when `active` signs.
///
/// The assignment partitions the subset family across the active members.
/// It is deterministic and balanced: subsets are taken in order of fewest
/// active holders first (ties by ascending mask) and each goes to the
/// least-loaded active holder (ties by lowest index). Every member of
/// `active` computes the same assignment.
pub fn recover_partial_secret(
    member: MemberIndex,
    active: SubsetMask,
    threshold: Threshold,
) -> Result<Vec<SubsetMask>, Error> {
    check_active_mask(active, threshold)?;
    if !active.contains(member) {
        return Err(Error::InvalidIndex);
    }
    let assignment = partition(active, threshold)?;
    Ok(assignment
        .into_iter()
        .filter(|(owner, _)| *owner == member)
        .map(|(_, mask)| mask)
        .collect())
}

/// The full `(owner, subset)` assignment for an active set.
pub(crate) fn partition(
    active: SubsetMask,
    threshold: Threshold,
) -> Result<Vec<(MemberIndex, SubsetMask)>, Error> {
    check_active_mask(active, threshold)?;
    let mut order = subsets_for(threshold);
    order.sort_by_key(|mask| ((mask.get() & active.get()).count_ones(), mask.get()));
    let mut loads = [0u16; MAX_MEMBERS as usize];
    let mut out = Vec::with_capacity(order.len());
    for mask in order {
        let mut best: Option<(u16, MemberIndex)> = None;
        for holder in active.members().filter(|m| mask.contains(*m)) {
            let slot = usize::from(holder.get().saturating_sub(1));
            let load = loads.get(slot).copied().ok_or(Error::InvalidIndex)?;
            if best.is_none_or(|(current, _)| load < current) {
                best = Some((load, holder));
            }
        }
        let (_, owner) = best.ok_or(Error::InvalidSubsetMask)?;
        let slot = usize::from(owner.get().saturating_sub(1));
        let load = loads.get_mut(slot).ok_or(Error::InvalidIndex)?;
        *load = load.saturating_add(1);
        out.push((owner, mask));
    }
    out.sort_by_key(|(_, mask)| mask.get());
    Ok(out)
}

/// All active-signer masks of size `t` for a shape, in ascending order.
pub fn active_sets(threshold: Threshold) -> Vec<SubsetMask> {
    let t = u32::from(threshold.t());
    (1u8..=threshold.full_mask())
        .filter(|mask| mask.count_ones() == t)
        .filter_map(|mask| SubsetMask::new(mask).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::ADMISSIBLE_SHAPES;

    fn binom(n: u32, k: u32) -> usize {
        (0..k).fold(1usize, |acc, i| acc * (n - i) as usize / (i + 1) as usize)
    }

    #[test]
    fn subset_family_sizes_order_and_leaders() {
        for (t, n) in ADMISSIBLE_SHAPES {
            let threshold = Threshold::new(t, n).unwrap();
            let family = subsets_for(threshold);
            assert_eq!(
                family.len(),
                binom(u32::from(n), u32::from(n - t + 1)),
                "{t}-of-{n}"
            );
            assert!(family.windows(2).all(|w| w[0] < w[1]));
            for mask in &family {
                assert_eq!(mask.len(), u32::from(n - t + 1));
                assert!(mask.within(n));
                let leader = leader_of(*mask).unwrap();
                assert!(mask.contains(leader));
                assert!(mask.members().all(|m| m >= leader));
            }
            for i in 1..=n {
                let member = MemberIndex::new(i).unwrap();
                let held = subsets_containing(member, threshold);
                assert!(held.iter().all(|mask| mask.contains(member)));
                assert_eq!(
                    held.len(),
                    binom(u32::from(n - 1), u32::from(n - t)),
                    "{t}-of-{n}"
                );
            }
        }
        let shape = Threshold::new(2, 3).unwrap();
        let masks: Vec<u8> = subsets_for(shape).iter().map(|m| m.get()).collect();
        assert_eq!(masks, [0b011, 0b101, 0b110]);
    }

    #[test]
    fn every_active_set_meets_every_subset() {
        for (t, n) in ADMISSIBLE_SHAPES {
            let threshold = Threshold::new(t, n).unwrap();
            let actives = active_sets(threshold);
            assert_eq!(actives.len(), binom(u32::from(n), u32::from(t)));
            for active in actives {
                for mask in subsets_for(threshold) {
                    assert_ne!(mask.get() & active.get(), 0);
                }
            }
        }
    }

    /// Exhaustive check over every shape and every active set: the per-member
    /// lists partition the subset family with no overlap and no gap, use only
    /// subsets each member holds, and reach the balanced load bound.
    #[test]
    fn recovery_partitions_every_active_set_exhaustively() {
        for (t, n) in ADMISSIBLE_SHAPES {
            let threshold = Threshold::new(t, n).unwrap();
            let family = subsets_for(threshold);
            let bound = family.len().div_ceil(usize::from(t));
            for active in active_sets(threshold) {
                let mut seen = Vec::new();
                for member in active.members() {
                    let mine = recover_partial_secret(member, active, threshold).unwrap();
                    assert!(mine.len() <= bound, "{t}-of-{n} {active:?}");
                    for mask in mine {
                        assert!(mask.contains(member));
                        assert!(!seen.contains(&mask), "overlap {mask:?}");
                        seen.push(mask);
                    }
                }
                seen.sort();
                assert_eq!(seen, family, "gap for {t}-of-{n} {active:?}");
            }
        }
    }

    #[test]
    fn recovery_rejects_bad_active_sets_and_outsiders() {
        let threshold = Threshold::new(3, 5).unwrap();
        let one = MemberIndex::new(1).unwrap();
        let two_members = SubsetMask::new(0b00011).unwrap();
        assert_eq!(
            recover_partial_secret(one, two_members, threshold),
            Err(Error::InvalidSubsetMask)
        );
        let beyond = SubsetMask::new(0b100011).unwrap();
        assert_eq!(
            recover_partial_secret(one, beyond, threshold),
            Err(Error::InvalidSubsetMask)
        );
        let others = SubsetMask::new(0b01110).unwrap();
        assert_eq!(
            recover_partial_secret(one, others, threshold),
            Err(Error::InvalidIndex)
        );
    }
}
