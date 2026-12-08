use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;

// Unambiguous alphabet: excludes 0/O and 1/I so codes survive manual
// transcription. Exactly 32 entries keeps `byte % 32` uniform.
const GENERATED_CODE_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const GENERATED_CODE_LENGTH: usize = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CouponDiscountKind {
    Percentage,
    FixedPerMonth,
}

impl CouponDiscountKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Percentage => "percentage",
            Self::FixedPerMonth => "fixed_per_month",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "percentage" => Some(Self::Percentage),
            "fixed_per_month" => Some(Self::FixedPerMonth),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CouponTerms {
    pub kind: CouponDiscountKind,
    pub percentage_rate_bp: Option<i32>,
    pub fixed_amount_minor: Option<i64>,
    pub currency: String,
    pub eligible_months: i32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CouponAllocationMath {
    /// Months actually discounted: min(purchased months, remaining allowance).
    pub eligible_months: u32,
    pub gross_unit_minor: i64,
    pub net_unit_minor: i64,
    pub gross_amount_minor: i64,
    pub discount_amount_minor: i64,
    pub net_amount_minor: i64,
}

pub fn compute_allocation(
    terms: &CouponTerms,
    gross_unit_minor: i64,
    months: u32,
    remaining_eligible_months: i32,
) -> Result<CouponAllocationMath, &'static str> {
    if gross_unit_minor <= 0 {
        return Err("gross unit amount must be positive");
    }
    if months == 0 {
        return Err("months must be a positive whole number");
    }

    let months_total = i64::from(months);
    let gross_amount_minor = gross_unit_minor
        .checked_mul(months_total)
        .ok_or("gross amount overflowed")?;

    let eligible_used = i64::from(remaining_eligible_months).clamp(0, months_total);

    let net_unit_minor = match terms.kind {
        CouponDiscountKind::Percentage => {
            let rate_bp = i64::from(
                terms
                    .percentage_rate_bp
                    .ok_or("percentage coupon requires a basis-point rate")?,
            );
            if !(1..=10000).contains(&rate_bp) {
                return Err("percentage rate must be between 1 and 10000 basis points");
            }
            // Round-half-up per month so preview and purchase agree exactly.
            let discount_unit = gross_unit_minor
                .checked_mul(rate_bp)
                .and_then(|value| value.checked_add(5000))
                .ok_or("discount amount overflowed")?
                / 10000;
            gross_unit_minor - discount_unit.min(gross_unit_minor)
        }
        CouponDiscountKind::FixedPerMonth => {
            let fixed = terms
                .fixed_amount_minor
                .ok_or("fixed coupon requires a minor-unit amount")?;
            if fixed <= 0 {
                return Err("fixed amount must be positive");
            }
            gross_unit_minor - fixed.min(gross_unit_minor)
        }
    };

    let discounted = eligible_used
        .checked_mul(net_unit_minor)
        .ok_or("net amount overflowed")?;
    let full_price = (months_total - eligible_used)
        .checked_mul(gross_unit_minor)
        .ok_or("net amount overflowed")?;
    let net_amount_minor = discounted
        .checked_add(full_price)
        .ok_or("net amount overflowed")?;
    let discount_amount_minor = gross_amount_minor
        .checked_sub(net_amount_minor)
        .ok_or("discount amount underflowed")?;

    Ok(CouponAllocationMath {
        eligible_months: eligible_used as u32,
        gross_unit_minor,
        net_unit_minor,
        gross_amount_minor,
        discount_amount_minor,
        net_amount_minor,
    })
}

pub fn normalize_coupon_code(input: &str) -> Option<String> {
    let normalized: String = input
        .trim()
        .chars()
        .filter(|ch| !matches!(ch, '-' | ' '))
        .map(|ch| ch.to_ascii_uppercase())
        .collect();
    if !(8..=48).contains(&normalized.len())
        || !normalized.chars().all(|ch| ch.is_ascii_alphanumeric())
    {
        return None;
    }
    Some(normalized)
}

pub fn coupon_code_hash(normalized: &str, pepper: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(pepper.as_bytes())
        .expect("HMAC accepts any key size");
    mac.update(normalized.as_bytes());
    format!("sha256:{}", hex::encode(mac.finalize().into_bytes()))
}

pub fn generate_coupon_code() -> String {
    let mut raw = [0u8; GENERATED_CODE_LENGTH];
    OsRng.fill_bytes(&mut raw);
    let mut code = String::with_capacity(GENERATED_CODE_LENGTH + 2);
    for (index, byte) in raw.iter().enumerate() {
        if index > 0 && index % 4 == 0 {
            code.push('-');
        }
        code.push(GENERATED_CODE_ALPHABET[usize::from(byte % 32)] as char);
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn percentage_terms(rate_bp: i32) -> CouponTerms {
        CouponTerms {
            kind: CouponDiscountKind::Percentage,
            percentage_rate_bp: Some(rate_bp),
            fixed_amount_minor: None,
            currency: "USD".to_string(),
            eligible_months: 36,
        }
    }

    fn fixed_terms(amount_minor: i64) -> CouponTerms {
        CouponTerms {
            kind: CouponDiscountKind::FixedPerMonth,
            percentage_rate_bp: None,
            fixed_amount_minor: Some(amount_minor),
            currency: "USD".to_string(),
            eligible_months: 36,
        }
    }

    #[test]
    fn percentage_discount_applies_per_eligible_month() {
        let terms = percentage_terms(2000);

        let single = compute_allocation(&terms, 1000, 1, 1).unwrap();
        assert_eq!(single.net_unit_minor, 800);
        assert_eq!(single.discount_amount_minor, 200);

        let allocation = compute_allocation(&terms, 1000, 6, 3).unwrap();
        assert_eq!(allocation.eligible_months, 3);
        assert_eq!(allocation.gross_amount_minor, 6000);
        assert_eq!(allocation.discount_amount_minor, 600);
        assert_eq!(allocation.net_amount_minor, 5400);
    }

    #[test]
    fn percentage_rounding_is_half_up_and_deterministic() {
        let terms = percentage_terms(5000);

        // 7 * 5000 / 10000 = 3.5 rounds half-up to a 4-unit discount.
        let allocation = compute_allocation(&terms, 7, 1, 1).unwrap();
        assert_eq!(allocation.net_unit_minor, 3);
        assert_eq!(allocation.discount_amount_minor, 4);
        assert_eq!(allocation, compute_allocation(&terms, 7, 1, 1).unwrap());
    }

    #[test]
    fn percentage_rate_cannot_discount_below_zero() {
        let terms = percentage_terms(10000);

        let allocation = compute_allocation(&terms, 1000, 2, 2).unwrap();
        assert_eq!(allocation.net_unit_minor, 0);
        assert_eq!(allocation.net_amount_minor, 0);
        assert_eq!(allocation.discount_amount_minor, 2000);
    }

    #[test]
    fn fixed_discount_caps_at_gross_unit() {
        let terms = fixed_terms(1500);

        let allocation = compute_allocation(&terms, 1000, 2, 2).unwrap();
        assert_eq!(allocation.net_unit_minor, 0);
        assert_eq!(allocation.net_amount_minor, 0);
        assert_eq!(allocation.discount_amount_minor, 2000);

        let partial = compute_allocation(&fixed_terms(250), 1000, 3, 2).unwrap();
        assert_eq!(partial.net_unit_minor, 750);
        assert_eq!(partial.net_amount_minor, 2500);
        assert_eq!(partial.discount_amount_minor, 500);
    }

    #[test]
    fn exhausted_allowance_produces_zero_discount_allocation() {
        let terms = percentage_terms(2000);

        let allocation = compute_allocation(&terms, 1000, 6, 0).unwrap();
        assert_eq!(allocation.eligible_months, 0);
        assert_eq!(allocation.gross_amount_minor, 6000);
        assert_eq!(allocation.net_amount_minor, 6000);
        assert_eq!(allocation.discount_amount_minor, 0);

        let negative = compute_allocation(&terms, 1000, 6, -4).unwrap();
        assert_eq!(negative, allocation);
    }

    #[test]
    fn compute_allocation_rejects_invalid_inputs() {
        let terms = percentage_terms(2000);

        assert!(compute_allocation(&terms, 0, 6, 3).is_err());
        assert!(compute_allocation(&terms, -5, 6, 3).is_err());
        assert!(compute_allocation(&terms, 1000, 0, 3).is_err());

        let mut missing_rate = terms.clone();
        missing_rate.percentage_rate_bp = None;
        assert!(compute_allocation(&missing_rate, 1000, 6, 3).is_err());

        assert!(compute_allocation(&percentage_terms(0), 1000, 6, 3).is_err());
        assert!(compute_allocation(&percentage_terms(10001), 1000, 6, 3).is_err());
        assert!(compute_allocation(&fixed_terms(0), 1000, 6, 3).is_err());

        let mut missing_fixed = fixed_terms(100);
        missing_fixed.fixed_amount_minor = None;
        assert!(compute_allocation(&missing_fixed, 1000, 6, 3).is_err());
    }

    #[test]
    fn discount_kind_round_trips_through_parse() {
        assert_eq!(CouponDiscountKind::Percentage.as_str(), "percentage");
        assert_eq!(
            CouponDiscountKind::FixedPerMonth.as_str(),
            "fixed_per_month"
        );
        assert_eq!(
            CouponDiscountKind::parse("percentage"),
            Some(CouponDiscountKind::Percentage)
        );
        assert_eq!(
            CouponDiscountKind::parse("fixed_per_month"),
            Some(CouponDiscountKind::FixedPerMonth)
        );
        assert_eq!(CouponDiscountKind::parse("unknown"), None);
    }

    #[test]
    fn normalization_accepts_mixed_input_and_rejects_bad_codes() {
        assert_eq!(
            normalize_coupon_code("  abcd-1234 efgh  ").as_deref(),
            Some("ABCD1234EFGH")
        );
        assert_eq!(
            normalize_coupon_code("XXXX-XXXX-XXXX").as_deref(),
            Some("XXXXXXXXXXXX")
        );
        assert_eq!(normalize_coupon_code("short1"), None);
        assert_eq!(normalize_coupon_code("ABC!DEFGH"), None);
        assert_eq!(normalize_coupon_code(&"A".repeat(49)), None);
        assert_eq!(normalize_coupon_code(""), None);
    }

    #[test]
    fn code_hash_uses_sha256_hex_format() {
        let hash = coupon_code_hash("ABCD1234", "test-pepper");

        assert!(hash.starts_with("sha256:"));
        let digest = &hash["sha256:".len()..];
        assert_eq!(digest.len(), 64);
        assert!(digest.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert_eq!(hash, coupon_code_hash("ABCD1234", "test-pepper"));
        assert_ne!(hash, coupon_code_hash("ABCD1235", "test-pepper"));
        assert_ne!(hash, coupon_code_hash("ABCD1234", "other-pepper"));
    }

    #[test]
    fn generated_codes_use_unambiguous_alphabet_and_grouped_display() {
        for _ in 0..64 {
            let code = generate_coupon_code();

            assert_eq!(code.len(), GENERATED_CODE_LENGTH + 2);
            let groups: Vec<&str> = code.split('-').collect();
            assert_eq!(groups.len(), 3);
            assert!(groups.iter().all(|group| group.len() == 4));

            let normalized = normalize_coupon_code(&code).expect("generated code normalizes");
            assert_eq!(normalized.len(), GENERATED_CODE_LENGTH);
            assert!(
                normalized
                    .bytes()
                    .all(|byte| GENERATED_CODE_ALPHABET.contains(&byte))
            );
            assert!(
                !normalized
                    .chars()
                    .any(|ch| matches!(ch, '0' | 'O' | '1' | 'I'))
            );
        }
    }
}
