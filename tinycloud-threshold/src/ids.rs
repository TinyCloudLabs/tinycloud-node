//! Bounded identifiers used in the version-two encodings.

use core::num::NonZeroU16;

use crate::error::Error;

/// Largest supported cohort size.
pub const MAX_MEMBERS: u16 = 6;

/// The admissible `(t, n)` cohort shapes.
pub const ADMISSIBLE_SHAPES: [(u16, u16); 7] =
    [(2, 3), (2, 4), (3, 4), (2, 5), (3, 5), (2, 6), (3, 6)];

/// A member position in the supported range `1..=6`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct MemberIndex(NonZeroU16);

impl MemberIndex {
    /// Reject zero and indices beyond the maximum cohort size.
    pub fn new(value: u16) -> Result<Self, Error> {
        if value > MAX_MEMBERS {
            return Err(Error::InvalidIndex);
        }
        NonZeroU16::new(value).map(Self).ok_or(Error::InvalidIndex)
    }

    /// Return the one-based member position.
    pub fn get(&self) -> u16 {
        self.0.get()
    }

    /// The single-bit mask `1 << (index - 1)` for this member.
    pub fn bit(&self) -> u8 {
        1u8.checked_shl(u32::from(self.get().saturating_sub(1)))
            .unwrap_or(0)
    }
}

/// One of the admissible cohort shapes `(t, n)`.
///
/// Every shape satisfies `n >= 2t - 1` or is exactly 3-of-4, so the shape
/// alone fixes the tolerated fault budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Threshold {
    t: u16,
    n: u16,
}

impl Threshold {
    /// Accept only the admissible shapes.
    pub fn new(t: u16, n: u16) -> Result<Self, Error> {
        if !ADMISSIBLE_SHAPES.contains(&(t, n)) {
            return Err(Error::InvalidThreshold);
        }
        Ok(Self { t, n })
    }

    /// Return the number of members needed to sign or unwrap.
    pub fn t(&self) -> u16 {
        self.t
    }

    /// Return the cohort size.
    pub fn n(&self) -> u16 {
        self.n
    }

    /// Confirm the fault budget of the shape: `n >= 2t - 1` tolerating
    /// `t - 1` faulty members, or exactly 3-of-4 tolerating one.
    pub fn check_cohort_budget(&self) -> Result<(), Error> {
        if (self.t, self.n) == (3, 4) {
            return Ok(());
        }
        let required = self
            .t
            .checked_sub(1)
            .and_then(|faults| self.t.checked_add(faults))
            .ok_or(Error::UnsupportedFaultBudget)?;
        if self.n < required {
            return Err(Error::UnsupportedFaultBudget);
        }
        Ok(())
    }

    /// Faulty members the shape tolerates: one for 3-of-4, otherwise `t - 1`.
    pub fn faults(&self) -> u16 {
        if (self.t, self.n) == (3, 4) {
            1
        } else {
            self.t.saturating_sub(1)
        }
    }

    /// Size `n - t + 1` of every replicated-sharing subset.
    pub fn subset_size(&self) -> u16 {
        self.n.saturating_sub(self.t).saturating_add(1)
    }

    /// Mask with one bit for every member `1..=n`.
    pub fn full_mask(&self) -> u8 {
        1u16.checked_shl(u32::from(self.n))
            .and_then(|bound| u8::try_from(bound.saturating_sub(1)).ok())
            .unwrap_or(0)
    }
}

/// A non-empty set of member positions as a six-bit mask `0x01..=0x3F`.
///
/// Bit `i - 1` is set for member `i`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SubsetMask(u8);

impl SubsetMask {
    /// Reject the empty mask and bits beyond member 6.
    pub fn new(value: u8) -> Result<Self, Error> {
        if value == 0 || value > 0x3f {
            return Err(Error::InvalidSubsetMask);
        }
        Ok(Self(value))
    }

    /// Return the raw mask.
    pub fn get(&self) -> u8 {
        self.0
    }

    /// Number of members in the set.
    pub fn len(&self) -> u32 {
        self.0.count_ones()
    }

    /// Always false: an empty mask cannot be constructed.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Whether `member` belongs to the set.
    pub fn contains(&self, member: MemberIndex) -> bool {
        self.0 & member.bit() != 0
    }

    /// Members of the set in ascending order.
    pub fn members(&self) -> impl Iterator<Item = MemberIndex> + '_ {
        (1..=MAX_MEMBERS)
            .filter_map(|i| MemberIndex::new(i).ok())
            .filter(|m| self.contains(*m))
    }

    /// Whether every member lies in `1..=n`.
    pub fn within(&self, n: u16) -> bool {
        u16::from(self.0).checked_shr(u32::from(n)).unwrap_or(0) == 0
    }
}

macro_rules! text_id {
    ($name:ident, $cap:literal, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub struct $name(String);

        impl $name {
            /// Preserve the supplied UTF-8 exactly, rejecting empty or oversized values.
            ///
            /// Limits are measured in bytes; no normalization or syntax rewriting is applied.
            pub fn new(value: impl Into<String>) -> Result<Self, Error> {
                let value = value.into();
                if value.is_empty() {
                    return Err(Error::InvalidLength);
                }
                if value.len() > $cap {
                    return Err(Error::LimitExceeded);
                }
                Ok(Self(value))
            }

            /// Borrow the exact supplied text.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Borrow the exact UTF-8 representation.
            pub fn as_bytes(&self) -> &[u8] {
                self.0.as_bytes()
            }
        }
    };
}

text_id!(
    NetworkUrn,
    1024,
    "A network URN containing 1 through 1024 UTF-8 bytes."
);
text_id!(
    KeyPath,
    1024,
    "A key path containing 1 through 1024 UTF-8 bytes."
);
text_id!(Did, 256, "A DID containing 1 through 256 UTF-8 bytes.");

macro_rules! counter {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub struct $name(u64);

        impl $name {
            /// Construct a counter with its exact numeric value.
            pub fn new(value: u64) -> Self {
                Self(value)
            }

            /// Return the numeric value.
            pub fn get(&self) -> u64 {
                self.0
            }

            /// Increment by one, refusing to wrap at `u64::MAX`.
            pub fn checked_next(&self) -> Result<Self, Error> {
                self.0
                    .checked_add(1)
                    .map(Self)
                    .ok_or(Error::CounterOverflow)
            }
        }
    };
}

counter!(Epoch, "A monotonically increasing key epoch.");
counter!(
    RekeyCounter,
    "A counter incremented when the master key changes."
);
counter!(
    KeyVersion,
    "The application-supplied version of an identity's key path."
);

macro_rules! fixed_id {
    ($name:ident, $length:literal, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub struct $name([u8; $length]);

        impl $name {
            /// Construct from the exact fixed-width representation.
            pub fn new(bytes: [u8; $length]) -> Self {
                Self(bytes)
            }

            /// Borrow the fixed-width representation.
            pub fn as_bytes(&self) -> &[u8; $length] {
                &self.0
            }
        }
    };
}

fixed_id!(WriteNonce, 16, "A record identity's per-write nonce.");
fixed_id!(CertDigest, 32, "A network-certificate digest.");
fixed_id!(TranscriptHash, 32, "A ceremony transcript hash.");
fixed_id!(RequestDigest, 32, "A decryption-request digest.");
fixed_id!(CeremonyId, 32, "A ceremony's fixed-width identifier.");
fixed_id!(
    SignSessionId,
    32,
    "A threshold-signing session's fixed-width identifier."
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_indices_and_threshold_limits() {
        assert_eq!(MemberIndex::new(0), Err(Error::InvalidIndex));
        assert_eq!(MemberIndex::new(7), Err(Error::InvalidIndex));
        assert_eq!(MemberIndex::new(u16::MAX), Err(Error::InvalidIndex));
        for i in 1..=6 {
            let m = MemberIndex::new(i).unwrap();
            assert_eq!(m.get(), i);
            assert_eq!(m.bit(), 1 << (i - 1));
        }
        for t in 0..=8 {
            for n in 0..=8 {
                let ok = ADMISSIBLE_SHAPES.contains(&(t, n));
                assert_eq!(Threshold::new(t, n).is_ok(), ok, "{t}-of-{n}");
            }
        }
        let expected_faults = [1, 1, 1, 1, 2, 1, 2];
        let expected_sizes = [2, 3, 2, 4, 3, 5, 4];
        for (i, (t, n)) in ADMISSIBLE_SHAPES.into_iter().enumerate() {
            let threshold = Threshold::new(t, n).unwrap();
            assert_eq!((threshold.t(), threshold.n()), (t, n));
            assert_eq!(threshold.check_cohort_budget(), Ok(()));
            assert_eq!(threshold.faults(), expected_faults[i]);
            assert_eq!(threshold.subset_size(), expected_sizes[i]);
            assert_eq!(u32::from(threshold.full_mask()).count_ones(), u32::from(n));
        }
        for (t, n) in [(2, 2), (3, 3), (4, 4), (4, 5), (4, 6), (5, 8), (9, 16)] {
            assert_eq!(Threshold::new(t, n), Err(Error::InvalidThreshold));
        }
    }

    #[test]
    fn subset_masks_are_nonempty_six_bit_sets() {
        assert_eq!(SubsetMask::new(0), Err(Error::InvalidSubsetMask));
        assert_eq!(SubsetMask::new(0x40), Err(Error::InvalidSubsetMask));
        assert_eq!(SubsetMask::new(0xff), Err(Error::InvalidSubsetMask));
        let mask = SubsetMask::new(0b101001).unwrap();
        assert_eq!(mask.len(), 3);
        assert!(!mask.is_empty());
        let members: Vec<u16> = mask.members().map(|m| m.get()).collect();
        assert_eq!(members, [1, 4, 6]);
        assert!(mask.within(6));
        assert!(!mask.within(5));
        assert!(mask.contains(MemberIndex::new(4).unwrap()));
        assert!(!mask.contains(MemberIndex::new(2).unwrap()));
    }

    #[test]
    fn text_limits_are_utf8_byte_limits_without_normalization() {
        assert_eq!(NetworkUrn::new(""), Err(Error::InvalidLength));
        assert_eq!(KeyPath::new(""), Err(Error::InvalidLength));
        assert_eq!(Did::new(""), Err(Error::InvalidLength));
        assert_eq!(NetworkUrn::new("n".repeat(1025)), Err(Error::LimitExceeded));
        assert_eq!(KeyPath::new("p".repeat(1025)), Err(Error::LimitExceeded));
        assert_eq!(Did::new("d".repeat(257)), Err(Error::LimitExceeded));
        assert!(NetworkUrn::new("é".repeat(512)).is_ok());
        assert_eq!(KeyPath::new("é".repeat(513)), Err(Error::LimitExceeded));
        assert!(Did::new("é".repeat(128)).is_ok());
        assert_eq!(Did::new("é".repeat(129)), Err(Error::LimitExceeded));
        let path = KeyPath::new("a/../b\0").unwrap();
        assert_eq!(path.as_str(), "a/../b\0");
        assert_eq!(path.as_bytes(), b"a/../b\0");
        assert_eq!(NetworkUrn::new("n").unwrap().as_str(), "n");
        assert_eq!(Did::new("d").unwrap().as_bytes(), b"d");
    }

    #[test]
    fn counters_increment_and_refuse_overflow() {
        assert_eq!(Epoch::new(0).checked_next().unwrap().get(), 1);
        assert_eq!(RekeyCounter::new(7).checked_next().unwrap().get(), 8);
        assert_eq!(KeyVersion::new(42).checked_next().unwrap().get(), 43);
        assert_eq!(
            Epoch::new(u64::MAX).checked_next(),
            Err(Error::CounterOverflow)
        );
        assert_eq!(
            RekeyCounter::new(u64::MAX).checked_next(),
            Err(Error::CounterOverflow)
        );
        assert_eq!(
            KeyVersion::new(u64::MAX).checked_next(),
            Err(Error::CounterOverflow)
        );
    }

    #[test]
    fn fixed_identifiers_preserve_every_byte() {
        assert_eq!(WriteNonce::new([0xff; 16]).as_bytes(), &[0xff; 16]);
        assert_eq!(CertDigest::new([1; 32]).as_bytes(), &[1; 32]);
        assert_eq!(TranscriptHash::new([2; 32]).as_bytes(), &[2; 32]);
        assert_eq!(RequestDigest::new([3; 32]).as_bytes(), &[3; 32]);
        assert_eq!(CeremonyId::new([4; 32]).as_bytes(), &[4; 32]);
        assert_eq!(SignSessionId::new([5; 32]).as_bytes(), &[5; 32]);
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn arbitrary_indices_and_thresholds_match_bounds(index in any::<u16>(), t in any::<u16>(), n in any::<u16>()) {
            prop_assert_eq!(MemberIndex::new(index).is_ok(), (1..=6).contains(&index));
            prop_assert_eq!(Threshold::new(t, n).is_ok(), ADMISSIBLE_SHAPES.contains(&(t, n)));
        }

        #[test]
        fn arbitrary_counters_use_checked_increment(value in any::<u64>()) {
            let expected = value.checked_add(1);
            prop_assert_eq!(Epoch::new(value).checked_next().ok().map(|v| v.get()), expected);
            prop_assert_eq!(RekeyCounter::new(value).checked_next().ok().map(|v| v.get()), expected);
            prop_assert_eq!(KeyVersion::new(value).checked_next().ok().map(|v| v.get()), expected);
        }
    }
}
