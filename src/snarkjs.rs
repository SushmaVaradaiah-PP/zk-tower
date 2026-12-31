use ark_bn254::{Bn254, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{BigInt, PrimeField};
use ark_groth16::{Proof, VerifyingKey};
use num_bigint::BigUint;
use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("invalid number")]
    InvalidNumber,

    #[error("invalid point")]
    InvalidPoint,

    #[error("invalid JSON")]
    InvalidJson(#[from] serde_json::Error),

    #[error("expected a groth16 proof on bn128")]
    UnsupportedProof,

    #[error("IC must have one point more than the public inputs")]
    WrongIcLength,
}

#[derive(Deserialize)]
struct RawProof {
    pi_a: Vec<String>,
    pi_b: Vec<Vec<String>>,
    pi_c: Vec<String>,
    protocol: String,
    curve: String,
}

#[derive(Deserialize)]
struct RawVerifyingKey {
    protocol: String,
    curve: String,

    #[serde(rename = "nPublic")]
    n_public: usize,
    vk_alpha_1: Vec<String>,
    vk_beta_2: Vec<Vec<String>>,
    vk_gamma_2: Vec<Vec<String>>,
    vk_delta_2: Vec<Vec<String>>,
    #[serde(rename = "IC")]
    ic: Vec<Vec<String>>,
}

pub fn parse_fr(s: &str) -> Result<Fr, ParseError> {
    parse_number(s)
}

fn parse_number<F: PrimeField<BigInt = BigInt<4>>>(s: &str) -> Result<F, ParseError> {
    // Reject if empty, longer than 78 characters or not all digits
    if s.is_empty() || s.len() > 78 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidNumber);
    }

    // Text to a number of any size
    let n = BigUint::parse_bytes(s.as_bytes(), 10).ok_or(ParseError::InvalidNumber)?;

    // Must fit in 256 bits
    let n = BigInt::<4>::try_from(n).map_err(|_| ParseError::InvalidNumber)?;

    // Must be smaller than the field's prime
    F::from_bigint(n).ok_or(ParseError::InvalidNumber)
}

pub fn format_fr(x: &Fr) -> String {
    BigUint::from(x.into_bigint()).to_string()
}

fn parse_g1(coords: &[String]) -> Result<G1Affine, ParseError> {
    // A G1 point is exactly [x,y,z]
    let [x, y, z] = coords else {
        return Err(ParseError::InvalidPoint);
    };

    // z = 1 means a normal point; z = 0 is infinity
    if z != "1" {
        return Err(ParseError::InvalidPoint);
    }

    // Build the point without checking it yet
    let point = G1Affine::new_unchecked(parse_number(x)?, parse_number(y)?);

    // Must be on the curve and in the group G1
    if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ParseError::InvalidPoint);
    }

    Ok(point)
}

fn parse_fq2(pair: &[String]) -> Result<Fq2, ParseError> {
    // An Fq2 number a + bi is exactly [a,b]
    let [a, b] = pair else {
        return Err(ParseError::InvalidPoint);
    };

    Ok(Fq2::new(parse_number(a)?, parse_number(b)?))
}

fn parse_g2(coords: &[Vec<String>]) -> Result<G2Affine, ParseError> {
    // A G2 point is exactly [x,y,z], and each one is a pair
    let [x, y, z] = coords else {
        return Err(ParseError::InvalidPoint);
    };

    // z = 1 + 0i means a normal point
    if z.as_slice() != ["1", "0"] {
        return Err(ParseError::InvalidPoint);
    }

    // Build the point without checking it yet
    let point = G2Affine::new_unchecked(parse_fq2(x)?, parse_fq2(y)?);

    // Must be on the curve and in the group G2
    if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ParseError::InvalidPoint);
    }

    Ok(point)
}

pub fn parse_proof(json: &str) -> Result<Proof<Bn254>, ParseError> {
    let raw: RawProof = serde_json::from_str(json)?;

    if raw.protocol != "groth16" || raw.curve != "bn128" {
        return Err(ParseError::UnsupportedProof);
    }

    Ok(Proof {
        a: parse_g1(&raw.pi_a)?,
        b: parse_g2(&raw.pi_b)?,
        c: parse_g1(&raw.pi_c)?,
    })
}

pub fn parse_verifying_key(json: &str) -> Result<VerifyingKey<Bn254>, ParseError> {
    let raw: RawVerifyingKey = serde_json::from_str(json)?;

    if raw.protocol != "groth16" || raw.curve != "bn128" {
        return Err(ParseError::UnsupportedProof);
    }

    if raw.ic.len() != raw.n_public + 1 {
        return Err(ParseError::WrongIcLength);
    }

    let mut ic = Vec::new();
    for point in &raw.ic {
        ic.push(parse_g1(point)?);
    }

    Ok(VerifyingKey {
        alpha_g1: parse_g1(&raw.vk_alpha_1)?,
        beta_g2: parse_g2(&raw.vk_beta_2)?,
        gamma_g2: parse_g2(&raw.vk_gamma_2)?,
        delta_g2: parse_g2(&raw.vk_delta_2)?,
        gamma_abc_g1: ic,
    })
}

pub fn parse_public_signals(json: &str) -> Result<Vec<Fr>, ParseError> {
    let raw: Vec<String> = serde_json::from_str(json)?;

    let mut signals = Vec::new();
    for s in &raw {
        signals.push(parse_fr(s)?);
    }

    Ok(signals)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Fq;
    use ark_ec::AffineRepr;
    use ark_groth16::{Groth16, prepare_verifying_key};

    const R: &str = "21888242871839275222246405745257275088548364400416034343698204186575808495617";

    #[test]
    fn parse_fr_accepts_only_plain_numbers_below_r() {
        assert_eq!(parse_fr("20261119").unwrap(), Fr::from(20261119u64));

        for bad in ["", "-1", "+1", "1_000", " 1", "0x10", R] {
            assert!(parse_fr(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn format_fr_reverses_parse_fr() {
        for text in ["0", "20261119"] {
            let x = parse_fr(text).unwrap();
            assert_eq!(format_fr(&x), text);
        }
    }

    #[test]
    fn each_field_has_its_own_limit() {
        const Q: &str =
            "21888242871839275222246405745257275088696311157297823662689037894645226208583";

        // r is too big for Fr, but q is slightly bigger than r, so it fits in Fq
        assert!(parse_number::<Fr>(Q).is_err());
        assert!(parse_number::<Fr>(R).is_err());
        assert!(parse_number::<Fq>(Q).is_err());
        assert!(parse_number::<Fq>(R).is_ok());
    }

    #[test]
    fn parse_g1_accepts_only_points_on_the_curve() {
        let point = |x: &str, y: &str, z: &str| [x.to_string(), y.to_string(), z.to_string()];

        assert_eq!(
            parse_g1(&point("1", "2", "1")).unwrap(),
            G1Affine::generator()
        );
        assert!(parse_g1(&point("1", "3", "1")).is_err()); // not on the curve
        assert!(parse_g1(&point("0", "1", "0")).is_err()); // infinity
        assert!(parse_g1(&point("1", "2", "1")[..2]).is_err()); // z is missing
    }

    #[test]
    fn parse_g2_accepts_only_points_on_the_curve() {
        let pair = |a: &str, b: &str| vec![a.to_string(), b.to_string()];

        // Write the G2 generator as text, the way snarkjs does
        let g = G2Affine::generator();
        let x = pair(&g.x.c0.to_string(), &g.x.c1.to_string());
        let y = pair(&g.y.c0.to_string(), &g.y.c1.to_string());
        let one = pair("1", "0");

        assert_eq!(parse_g2(&[x.clone(), y.clone(), one.clone()]).unwrap(), g);

        // x and y in the wrong order: not on the curve
        assert!(parse_g2(&[y.clone(), x.clone(), one]).is_err());
        // infinity
        assert!(parse_g2(&[x, y, pair("0", "0")]).is_err());
    }

    const PROOF: &str = include_str!("../tests/fixtures/proof.json");

    #[test]
    fn parse_proof_reads_alices_proof() {
        assert!(parse_proof(PROOF).is_ok());

        assert!(parse_proof("not json").is_err());
        assert!(parse_proof(&PROOF.replace("groth16", "plonk")).is_err());
        assert!(parse_proof(&PROOF.replace("bn128", "bls12381")).is_err());
    }

    const VERIFYING_KEY: &str = include_str!("../tests/fixtures/verification_key.json");

    #[test]
    fn parse_verifying_key_reads_the_age_over_key() {
        let vk = parse_verifying_key(VERIFYING_KEY).unwrap();
        assert_eq!(vk.gamma_abc_g1.len(), 4);

        assert!(parse_verifying_key("not json").is_err());
        assert!(parse_verifying_key(&VERIFYING_KEY.replace("groth16", "plonk")).is_err());

        // Says 4 public inputs, but IC only has points for 3
        let wrong_count = VERIFYING_KEY.replace("\"nPublic\": 3", "\"nPublic\": 4");
        assert!(matches!(
            parse_verifying_key(&wrong_count),
            Err(ParseError::WrongIcLength)
        ));
    }

    const PUBLIC: &str = include_str!("../tests/fixtures/public.json");

    #[test]
    fn alices_proof_verifies() {
        let vk = parse_verifying_key(VERIFYING_KEY).unwrap();
        let proof = parse_proof(PROOF).unwrap();
        let public = parse_public_signals(PUBLIC).unwrap();

        let pvk = prepare_verifying_key(&vk);
        assert!(Groth16::<Bn254>::verify_proof(&pvk, &proof, &public).unwrap());
    }

    fn verifies(proof: &Proof<Bn254>, public: &[Fr]) -> bool {
        let vk = parse_verifying_key(VERIFYING_KEY).unwrap();
        let pvk = prepare_verifying_key(&vk);
        Groth16::<Bn254>::verify_proof(&pvk, proof, public).unwrap()
    }

    // Cheating tests
    #[test]
    fn changed_public_inputs_are_rejected() {
        let proof = parse_proof(PROOF).unwrap();
        let public = parse_public_signals(PUBLIC).unwrap();
        assert!(verifies(&proof, &public));

        for i in 0..public.len() {
            let mut changed = public.clone();
            changed[i] += Fr::from(1);
            assert!(!verifies(&proof, &changed), "input {i} was changed");
        }
    }

    #[test]
    fn changed_proof_is_rejected() {
        let mut proof = parse_proof(PROOF).unwrap();
        let public = parse_public_signals(PUBLIC).unwrap();

        // Still a valid point on the curve, but not the one Alice computed
        proof.c = G1Affine::generator();
        assert!(!verifies(&proof, &public));
    }

    #[test]
    fn missing_public_input_is_an_error() {
        let vk = parse_verifying_key(VERIFYING_KEY).unwrap();
        let pvk = prepare_verifying_key(&vk);
        let proof = parse_proof(PROOF).unwrap();
        let public = parse_public_signals(PUBLIC).unwrap();

        assert!(Groth16::<Bn254>::verify_proof(&pvk, &proof, &public[..2]).is_err());
    }
}
