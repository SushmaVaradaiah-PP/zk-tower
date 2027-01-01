pub mod layer;
pub mod snarkjs;

#[cfg(test)]
mod tests {
    // Fq = a point's x and y coordinates
    // Fr = the number of times a point is added to itself
    // G1Affine = a point (x, y) in the group G1
    use ark_bn254::{Fq, Fr, G1Affine};
    use ark_ec::{AffineRepr, CurveGroup};

    #[test]
    fn steps_and_positions() {
        // The generator reaches every other point in G1 by adding it to itself.
        // On BN254, G = (1, 2).
        let g = G1Affine::generator();
        assert_eq!(g.x, Fq::from(1));
        assert_eq!(g.y, Fq::from(2));

        // n x G = G + G + G + G + G
        // Given only the resulting point, n is infeasible to recover when it is
        // large and random (discrete log problem).
        let n = Fr::from(5);
        let point = (g * n).into_affine();

        // The point must satisfy the curve equation y^2 = x^3 + 3.
        assert!(point.is_on_curve());

        // Fr wraps at r, the number of points in G1, so -1 is r - 1.
        let last_step = -Fr::from(1);

        // (r - 1) x G + G = r x G = the point at infinity
        let back_at_start = (g * last_step + g).into_affine();
        assert!(back_at_start.is_zero());

        // One more step lands on G again.
        let one_more = (back_at_start + g).into_affine();
        assert_eq!(one_more, g);
    }
}
