// Author: dWallet Labs, Ltd.
// SPDX-License-Identifier: CC-BY-NC-ND-4.0

use std::ops::{Add, AddAssign, Mul, Neg, Sub, SubAssign};

use crypto_bigint::{Concat, Encoding, Int, Split, Uint};

use group::linear_combination::linearly_combine_bounded_or_scale;
use group::{Error, ErrorKind, GroupElement};

use crate::equivalence_class::{
    public_parameters::PublicParameters, EquivalenceClass, EquivalenceClassOps,
};
use crate::ibqf::{compact::CompactIbqf, Ibqf};

impl<const DISCRIMINANT_LIMBS: usize> Neg for EquivalenceClass<DISCRIMINANT_LIMBS>
where
    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<DISCRIMINANT_LIMBS>: Encoding,
{
    type Output = Self;

    fn neg(self) -> Self::Output {
        Self {
            representative: self.representative.inverse(),
            discriminant: self.discriminant,
        }
    }
}

impl<const HALF: usize, const DISCRIMINANT_LIMBS: usize, const DOUBLE: usize> Add<Self>
    for EquivalenceClass<DISCRIMINANT_LIMBS>
where
    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<HALF>: Concat<Output = Uint<DISCRIMINANT_LIMBS>>,
    Uint<DISCRIMINANT_LIMBS>: Encoding + Concat<Output = Uint<DOUBLE>> + Split<Output = Uint<HALF>>,
    Uint<DOUBLE>: Split<Output = Uint<DISCRIMINANT_LIMBS>>,
{
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        self.add(&rhs)
    }
}

impl<'r, const HALF: usize, const DISCRIMINANT_LIMBS: usize, const DOUBLE: usize> Add<&'r Self>
    for EquivalenceClass<DISCRIMINANT_LIMBS>
where
    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<HALF>: Concat<Output = Uint<DISCRIMINANT_LIMBS>>,
    Uint<DISCRIMINANT_LIMBS>: Encoding + Concat<Output = Uint<DOUBLE>> + Split<Output = Uint<HALF>>,
    Uint<DOUBLE>: Split<Output = Uint<DISCRIMINANT_LIMBS>>,
{
    type Output = Self;

    // TODO(#35): get rid of unwrap
    fn add(self, rhs: &'r Self) -> Self::Output {
        EquivalenceClass::mul(&self, rhs).unwrap()
    }
}

impl<const HALF: usize, const DISCRIMINANT_LIMBS: usize, const DOUBLE: usize> Sub<Self>
    for EquivalenceClass<DISCRIMINANT_LIMBS>
where
    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<HALF>: Concat<Output = Uint<DISCRIMINANT_LIMBS>>,
    Uint<DISCRIMINANT_LIMBS>: Encoding + Concat<Output = Uint<DOUBLE>> + Split<Output = Uint<HALF>>,
    Uint<DOUBLE>: Split<Output = Uint<DISCRIMINANT_LIMBS>>,
{
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        self.sub(&rhs)
    }
}

impl<'r, const HALF: usize, const DISCRIMINANT_LIMBS: usize, const DOUBLE: usize> Sub<&'r Self>
    for EquivalenceClass<DISCRIMINANT_LIMBS>
where
    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<HALF>: Concat<Output = Uint<DISCRIMINANT_LIMBS>>,
    Uint<DISCRIMINANT_LIMBS>: Encoding + Concat<Output = Uint<DOUBLE>> + Split<Output = Uint<HALF>>,
    Uint<DOUBLE>: Split<Output = Uint<DISCRIMINANT_LIMBS>>,
{
    type Output = Self;

    // TODO(#35): get rid of unwrap
    fn sub(self, rhs: &'r Self) -> Self::Output {
        self.div(rhs).unwrap()
    }
}

impl<const HALF: usize, const DISCRIMINANT_LIMBS: usize, const DOUBLE: usize> AddAssign<Self>
    for EquivalenceClass<DISCRIMINANT_LIMBS>
where
    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<HALF>: Concat<Output = Uint<DISCRIMINANT_LIMBS>>,
    Uint<DISCRIMINANT_LIMBS>: Encoding + Concat<Output = Uint<DOUBLE>> + Split<Output = Uint<HALF>>,
    Uint<DOUBLE>: Split<Output = Uint<DISCRIMINANT_LIMBS>>,
{
    fn add_assign(&mut self, rhs: Self) {
        self.representative = self.add(&rhs).representative;
    }
}

impl<'r, const HALF: usize, const DISCRIMINANT_LIMBS: usize, const DOUBLE: usize>
    AddAssign<&'r Self> for EquivalenceClass<DISCRIMINANT_LIMBS>
where
    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<HALF>: Concat<Output = Uint<DISCRIMINANT_LIMBS>>,
    Uint<DISCRIMINANT_LIMBS>: Encoding + Concat<Output = Uint<DOUBLE>> + Split<Output = Uint<HALF>>,
    Uint<DOUBLE>: Split<Output = Uint<DISCRIMINANT_LIMBS>>,
{
    fn add_assign(&mut self, rhs: &'r Self) {
        self.representative = self.add(rhs).representative;
    }
}

impl<const HALF: usize, const DISCRIMINANT_LIMBS: usize, const DOUBLE: usize> SubAssign<Self>
    for EquivalenceClass<DISCRIMINANT_LIMBS>
where
    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<HALF>: Concat<Output = Uint<DISCRIMINANT_LIMBS>>,
    Uint<DISCRIMINANT_LIMBS>: Encoding + Concat<Output = Uint<DOUBLE>> + Split<Output = Uint<HALF>>,
    Uint<DOUBLE>: Split<Output = Uint<DISCRIMINANT_LIMBS>>,
{
    fn sub_assign(&mut self, rhs: Self) {
        self.representative = self.sub(rhs).representative;
    }
}

impl<'r, const HALF: usize, const DISCRIMINANT_LIMBS: usize, const DOUBLE: usize>
    SubAssign<&'r Self> for EquivalenceClass<DISCRIMINANT_LIMBS>
where
    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<HALF>: Concat<Output = Uint<DISCRIMINANT_LIMBS>>,
    Uint<DISCRIMINANT_LIMBS>: Encoding + Concat<Output = Uint<DOUBLE>> + Split<Output = Uint<HALF>>,
    Uint<DOUBLE>: Split<Output = Uint<DISCRIMINANT_LIMBS>>,
{
    fn sub_assign(&mut self, rhs: &'r Self) {
        self.representative = self.sub(rhs).representative;
    }
}

impl<const DISCRIMINANT_LIMBS: usize> From<EquivalenceClass<DISCRIMINANT_LIMBS>>
    for CompactIbqf<DISCRIMINANT_LIMBS>
where
    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<DISCRIMINANT_LIMBS>: Encoding,
{
    fn from(value: EquivalenceClass<DISCRIMINANT_LIMBS>) -> Self {
        // safe to unwrap; equivalence_class always contains a reduced representative.
        value.representative.try_into().unwrap()
    }
}

impl<const HALF: usize, const DISCRIMINANT_LIMBS: usize, const DOUBLE: usize> GroupElement
    for EquivalenceClass<DISCRIMINANT_LIMBS>
where
    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<HALF>: Concat<Output = Uint<DISCRIMINANT_LIMBS>>,
    Uint<DISCRIMINANT_LIMBS>: Encoding + Concat<Output = Uint<DOUBLE>> + Split<Output = Uint<HALF>>,
    Uint<DOUBLE>: Split<Output = Uint<DISCRIMINANT_LIMBS>>,
{
    type Value = CompactIbqf<DISCRIMINANT_LIMBS>;
    type PublicParameters = PublicParameters<DISCRIMINANT_LIMBS>;

    fn new(value: Self::Value, public_parameters: &Self::PublicParameters) -> group::Result<Self> {
        let discriminant = *public_parameters.discriminant();

        Ibqf::try_from((value, discriminant))
            .map(|form| Self {
                representative: form,
                discriminant,
            })
            .map_err(|_| Error::from(ErrorKind::InvalidGroupElement))
    }

    fn neutral(&self) -> Self {
        self.unit()
    }

    fn neutral_from_public_parameters(
        public_parameters: &Self::PublicParameters,
    ) -> group::Result<Self> {
        Ok(EquivalenceClass::unit_for_class(
            public_parameters.discriminant(),
        ))
    }

    fn add_constant_time(&self, other: &Self, _public_parameters: &Self::PublicParameters) -> Self {
        *self + other
    }

    fn sub_constant_time(&self, other: &Self, _public_parameters: &Self::PublicParameters) -> Self {
        *self - other
    }

    fn neg_constant_time(&self, _public_parameters: &Self::PublicParameters) -> Self {
        (*self).neg()
    }

    fn scale<const LIMBS: usize>(
        &self,
        scalar: &Uint<LIMBS>,
        _public_parameters: &Self::PublicParameters,
    ) -> Self {
        self.pow(scalar)
    }

    fn scale_vartime<const LIMBS: usize>(
        &self,
        scalar: &Uint<LIMBS>,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        let scalar_bits = scalar.bits_vartime();
        match public_parameters.get_accelerator_for(&self.representative, scalar_bits) {
            Some(accelerator) => Self::pow_multifold_accelerated_vartime(accelerator, scalar),
            None => self.pow_vartime(scalar),
        }
    }

    fn scale_bounded<const LIMBS: usize>(
        &self,
        scalar: &Uint<LIMBS>,
        scalar_bits: u32,
        _public_parameters: &Self::PublicParameters,
    ) -> Self {
        self.pow_bounded(scalar, scalar_bits)
    }

    fn scale_bounded_vartime<const LIMBS: usize>(
        &self,
        scalar: &Uint<LIMBS>,
        scalar_bits: u32,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        match public_parameters.get_accelerator_for(&self.representative, scalar_bits) {
            Some(accelerator) => {
                Self::pow_bounded_multifold_accelerated_vartime(accelerator, scalar, scalar_bits)
            }
            None => self.pow_bounded_vartime(scalar, scalar_bits),
        }
    }

    fn scale_integer_bounded<const LIMBS: usize>(
        &self,
        integer: &Int<LIMBS>,
        scalar_bits: u32,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        group::scale_integer_bounded(self, integer, scalar_bits, public_parameters)
    }

    fn scale_integer<const LIMBS: usize>(
        &self,
        integer: &Int<LIMBS>,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        self.scale_integer_bounded(integer, Uint::<LIMBS>::BITS, public_parameters)
    }

    fn scale_integer_vartime<const LIMBS: usize>(
        &self,
        scalar: &Int<LIMBS>,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        let (abs_scalar, scalar_is_negative) = scalar.abs_sign();
        let scalar_bits = abs_scalar.bits_vartime();
        let scaled_by_absolute_value_scalar =
            match public_parameters.get_accelerator_for(&self.representative, scalar_bits) {
                Some(accelerator) => Self::pow_bounded_multifold_accelerated_vartime(
                    accelerator,
                    &abs_scalar,
                    scalar_bits,
                ),
                None => self.scale_bounded_vartime(&abs_scalar, scalar_bits, public_parameters),
            };

        if bool::from(scalar_is_negative) {
            scaled_by_absolute_value_scalar.neg_constant_time(public_parameters)
        } else {
            scaled_by_absolute_value_scalar
        }
    }

    fn scale_integer_bounded_vartime<const LIMBS: usize>(
        &self,
        integer: &Int<LIMBS>,
        scalar_bits: u32,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        let (abs_scalar, scalar_is_negative) = integer.abs_sign();
        let scaled_by_absolute_value_scalar =
            match public_parameters.get_accelerator_for(&self.representative, scalar_bits) {
                Some(accelerator) => Self::pow_bounded_multifold_accelerated_vartime(
                    accelerator,
                    &abs_scalar,
                    scalar_bits,
                ),
                None => self.scale_bounded_vartime(&abs_scalar, scalar_bits, public_parameters),
            };

        if bool::from(scalar_is_negative) {
            scaled_by_absolute_value_scalar.neg_constant_time(public_parameters)
        } else {
            scaled_by_absolute_value_scalar
        }
    }

    fn scale_randomized_public_base<const LIMBS: usize>(
        &self,
        scalar: &Uint<LIMBS>,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        let scalar_bits = Uint::<LIMBS>::BITS;
        match public_parameters.get_accelerator_for(&self.representative, scalar_bits) {
            Some(accelerator) => {
                Self::pow_bounded_multifold_accelerated_randomized(accelerator, scalar, scalar_bits)
            }
            None => self.pow_public_base_randomized(scalar),
        }
    }

    fn scale_randomized_public_base_bounded<const LIMBS: usize>(
        &self,
        scalar: &Uint<LIMBS>,
        scalar_bits: u32,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        match public_parameters.get_accelerator_for(&self.representative, scalar_bits) {
            Some(accelerator) => {
                Self::pow_bounded_multifold_accelerated_randomized(accelerator, scalar, scalar_bits)
            }
            None => self.pow_public_base_bounded_randomized(scalar, scalar_bits),
        }
    }

    fn scale_integer_randomized_public_base<const LIMBS: usize>(
        &self,
        integer: &Int<LIMBS>,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        let scalar_bits = Uint::<LIMBS>::BITS;
        match public_parameters.get_accelerator_for(&self.representative, scalar_bits) {
            Some(accelerator) => {
                let (abs_scalar, scalar_is_negative) = integer.abs_sign();
                Self::pow_bounded_multifold_accelerated_randomized(
                    accelerator,
                    &abs_scalar,
                    scalar_bits,
                )
                .wrapping_negate_if(scalar_is_negative.into())
            }
            None => self.pow_public_base_integer_randomized(integer),
        }
    }

    fn scale_integer_randomized_public_base_bounded<const LIMBS: usize>(
        &self,
        integer: &Int<LIMBS>,
        scalar_bits: u32,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        match public_parameters.get_accelerator_for(&self.representative, scalar_bits) {
            Some(accelerator) => {
                let (abs_scalar, scalar_is_negative) = integer.abs_sign();
                Self::pow_bounded_multifold_accelerated_randomized(
                    accelerator,
                    &abs_scalar,
                    scalar_bits,
                )
                .wrapping_negate_if(scalar_is_negative.into())
            }
            None => self.pow_public_base_integer_bounded_randomized(integer, scalar_bits),
        }
    }

    fn scale_randomized<const LIMBS: usize>(
        &self,
        scalar: &Uint<LIMBS>,
        _public_parameters: &Self::PublicParameters,
    ) -> Self {
        self.pow_randomized(scalar)
    }

    fn scale_randomized_bounded<const LIMBS: usize>(
        &self,
        scalar: &Uint<LIMBS>,
        scalar_bits: u32,
        _public_parameters: &Self::PublicParameters,
    ) -> Self {
        self.pow_bounded_randomized(scalar, scalar_bits)
    }

    fn scale_integer_randomized<const LIMBS: usize>(
        &self,
        integer: &Int<LIMBS>,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        self.scale_integer_randomized_bounded(integer, Uint::<LIMBS>::BITS, public_parameters)
    }

    fn scale_integer_randomized_bounded<const LIMBS: usize>(
        &self,
        integer: &Int<LIMBS>,
        scalar_bits: u32,
        _public_parameters: &Self::PublicParameters,
    ) -> Self {
        let (abs_scalar, scalar_is_negative) = integer.abs_sign();
        self.pow_bounded_randomized(&abs_scalar, scalar_bits)
            .wrapping_negate_if(scalar_is_negative.into())
    }

    fn scale_public_base<const LIMBS: usize>(
        &self,
        scalar: &Uint<LIMBS>,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        self.scale_public_base_bounded(scalar, Uint::<LIMBS>::BITS, public_parameters)
    }

    fn scale_public_base_bounded<const LIMBS: usize>(
        &self,
        scalar: &Uint<LIMBS>,
        scalar_bits: u32,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        match public_parameters.get_accelerator_for(&self.representative, scalar_bits) {
            Some(accelerator) => {
                Self::pow_bounded_multifold_accelerated(accelerator, scalar, scalar_bits)
            }
            None => self.pow_public_base_bounded(scalar, scalar_bits),
        }
    }

    fn scale_integer_public_base<const LIMBS: usize>(
        &self,
        integer: &Int<LIMBS>,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        self.scale_integer_public_base_bounded(integer, Uint::<LIMBS>::BITS, public_parameters)
    }

    fn scale_integer_public_base_bounded<const LIMBS: usize>(
        &self,
        integer: &Int<LIMBS>,
        scalar_bits: u32,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        let (abs_scalar, scalar_is_negative) = integer.abs_sign();
        self.scale_public_base_bounded(&abs_scalar, scalar_bits, public_parameters)
            .wrapping_negate_if(scalar_is_negative.into())
    }

    fn scale_vartime_scalar<const LIMBS: usize>(
        &self,
        scalar: &Uint<LIMBS>,
        public_parameters: &Self::PublicParameters,
    ) -> Self {
        self.scale_bounded(scalar, scalar.bits_vartime(), public_parameters)
    }

    fn scale_randomized_vartime_scalar<const LIMBS: usize>(
        &self,
        scalar: &Uint<LIMBS>,
        _public_parameters: &Self::PublicParameters,
    ) -> Self {
        self.pow_bounded_randomized(scalar, scalar.bits_vartime())
    }

    fn scale_integer_randomized_vartime_scalar<const LIMBS: usize>(
        &self,
        integer: &Int<LIMBS>,
        _public_parameters: &Self::PublicParameters,
    ) -> Self {
        let (abs_scalar, scalar_is_negative) = integer.abs_sign();
        let scaled_by_absolute_value_scalar =
            self.pow_bounded_randomized(&abs_scalar, abs_scalar.bits_vartime());

        if bool::from(scalar_is_negative) {
            scaled_by_absolute_value_scalar.neg_constant_time(_public_parameters)
        } else {
            scaled_by_absolute_value_scalar
        }
    }

    fn add_randomized(&self, other: &Self, _public_parameters: &Self::PublicParameters) -> Self {
        // TODO(#35): get rid of unwrap
        self.mul_randomized(other).unwrap()
    }

    fn add_vartime(&self, other: &Self, _public_parameters: &Self::PublicParameters) -> Self {
        // TODO(#35): get rid of unwrap
        self.mul_vartime(other).unwrap()
    }

    fn sub_randomized(&self, other: &Self, _public_parameters: &Self::PublicParameters) -> Self {
        // TODO(#35): get rid of unwrap
        self.div(other).unwrap()
    }

    fn sub_vartime(&self, other: &Self, _public_parameters: &Self::PublicParameters) -> Self {
        // TODO(#35): get rid of unwrap
        self.div_vartime(other).unwrap()
    }

    fn double(&self, _public_parameters: &Self::PublicParameters) -> Self {
        self.square()
    }

    fn double_vartime(&self, _public_parameters: &Self::PublicParameters) -> Self {
        self.square_vartime()
    }

    fn linearly_combine_bounded<const RHS_LIMBS: usize>(
        bases_and_multiplicands: Vec<(Self, Uint<RHS_LIMBS>)>,
        exponent_bits: u32,
        public_parameters: &Self::PublicParameters,
    ) -> group::Result<Self> {
        linearly_combine_bounded_or_scale(
            bases_and_multiplicands,
            exponent_bits,
            true,
            public_parameters,
        )
    }

    fn linearly_combine_bounded_vartime<const RHS_LIMBS: usize>(
        bases_and_multiplicands: Vec<(Self, Uint<RHS_LIMBS>)>,
        exponent_bits: u32,
        public_parameters: &Self::PublicParameters,
    ) -> group::Result<Self> {
        linearly_combine_bounded_or_scale(
            bases_and_multiplicands,
            exponent_bits,
            false,
            public_parameters,
        )
    }
}

impl<
        const HALF: usize,
        const DISCRIMINANT_LIMBS: usize,
        const DOUBLE: usize,
        const SCALAR_LIMBS: usize,
    > Mul<Uint<SCALAR_LIMBS>> for EquivalenceClass<DISCRIMINANT_LIMBS>
where
    Uint<SCALAR_LIMBS>: Encoding,

    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<HALF>: Concat<Output = Uint<DISCRIMINANT_LIMBS>>,
    Uint<DISCRIMINANT_LIMBS>: Encoding + Concat<Output = Uint<DOUBLE>> + Split<Output = Uint<HALF>>,
    Uint<DOUBLE>: Split<Output = Uint<DISCRIMINANT_LIMBS>>,
{
    type Output = EquivalenceClass<DISCRIMINANT_LIMBS>;

    fn mul(self, rhs: Uint<SCALAR_LIMBS>) -> Self::Output {
        let public_parameters = PublicParameters::new_unaccelerated(*self.discriminant());
        self.scale(&rhs, &public_parameters)
    }
}

impl<
        'r,
        const HALF: usize,
        const DISCRIMINANT_LIMBS: usize,
        const DOUBLE: usize,
        const SCALAR_LIMBS: usize,
    > Mul<&'r Uint<SCALAR_LIMBS>> for EquivalenceClass<DISCRIMINANT_LIMBS>
where
    Uint<SCALAR_LIMBS>: Encoding,

    Int<DISCRIMINANT_LIMBS>: Encoding,
    Uint<HALF>: Concat<Output = Uint<DISCRIMINANT_LIMBS>>,
    Uint<DISCRIMINANT_LIMBS>: Encoding + Concat<Output = Uint<DOUBLE>> + Split<Output = Uint<HALF>>,
    Uint<DOUBLE>: Split<Output = Uint<DISCRIMINANT_LIMBS>>,
{
    type Output = EquivalenceClass<DISCRIMINANT_LIMBS>;

    fn mul(self, rhs: &'r Uint<SCALAR_LIMBS>) -> Self::Output {
        let public_parameters = PublicParameters::new_unaccelerated(*self.discriminant());
        self.scale(rhs, &public_parameters)
    }
}

#[cfg(test)]
mod tests {
    use crypto_bigint::{I2048, U1024, U128, U2048};

    use group::GroupElement;

    use crate::discriminant::Discriminant;
    use crate::encryption_key;
    use crate::encryption_key::public_parameters::Instantiate;
    use crate::equivalence_class::PublicParameters;
    use crate::ibqf::Ibqf;
    use crate::setup::get_setup_parameters_secp256k1;
    use crate::{CompactIbqf, EquivalenceClass};

    /// The 128-bit exponent of issue 708.
    const ISSUE_708_CHALLENGE: U128 = U128::from_be_hex("C3A5C85C97CB3127B492B66FBE98F273");

    /// The form $(a, b, 2a)$ of issue 708 for the secp256k1 setup parameters.
    ///
    /// It has the right discriminant, is primitive and is reduced, so [`EquivalenceClass::new`]
    /// accepts it. Here $\gcd(a, b) = 1$ and $c = 2a$, so doubling it calls
    /// `partial_xgcd_vartime(0, a, threshold)`, where $a$ has 929 bits and the threshold is 481.
    ///
    /// The form is decoded the way a form arrives from another party: BCS bytes to a
    /// [`CompactIbqf`], then [`EquivalenceClass::new`].
    fn get_issue_708_secp256k1_form() -> EquivalenceClass<{ U2048::LIMBS }> {
        let a = U1024::from_be_hex(concat![
            "00000000000000000000000150CC7DEF25B826C79ADD447DE67FB033985B28F4",
            "4162AC0664B5B0574DDDEB3F89F7FA6E58D3B9595CB9956C5BF2DBE925545DCD",
            "50E75AB69F45CE1D7E3ADBDC7C2DCA2D36949D95AAEE24FFC1ECF72D1DDEE79D",
            "1C5B2A803943C0EB3989B347C97223B48CCE0110353E93AE0273EF5D925F90A0"
        ]);
        let b = U1024::from_be_hex(concat![
            "000000000000000000000000D281F73FD3903FD596E62B442BB8E8573D70F2F1",
            "1C9F2C8F433AE278E8A90BA7430309272AC69D7E7776FD94CDC2B65B642AE45D",
            "E8A605F59545D976A4697B6B2FD0FEA1C1C32170AE1FF653A1948E6791B1DB04",
            "57DB4EA8680D2C56A0E83C7D37C3B549687991ACFAD6BFCEBF584FFFB4916EF1"
        ]);

        // The compact encoding holds $b$ in the upper half and $a$ in the lower half.
        let compact_value: U2048 = a.concat(&b);
        let wire = bcs::to_bytes(&compact_value).unwrap();
        let compact: CompactIbqf<{ U2048::LIMBS }> = bcs::from_bytes(&wire).unwrap();

        let setup_parameters = get_setup_parameters_secp256k1();
        let form = EquivalenceClass::new(
            compact,
            setup_parameters.equivalence_class_public_parameters(),
        )
        .unwrap();

        // The decoded form is $(a, b, 2a)$.
        let a: I2048 = *a.resize::<{ U2048::LIMBS }>().as_int();
        let b: I2048 = *b.resize::<{ U2048::LIMBS }>().as_int();
        assert_eq!(form.representative().a().get(), a);
        assert_eq!(*form.representative().b(), b);
        assert_eq!(form.representative().c().get(), a.shl_vartime(1));

        form
    }

    #[test]
    fn test_ec_new() {
        let disc = Discriminant::<{ U128::LIMBS }>::new_u64(3372547, 0, 1).unwrap();
        let public_parameters = PublicParameters::new_unaccelerated(disc);

        // This CompactIbqf is malicious since it points to an unreduced form.
        let malicious_compact =
            CompactIbqf::new_unchecked(U128::from_be_hex("FFFFFFFFFFFFFFFC0000000000006337"));
        let ec = EquivalenceClass::new(malicious_compact, &public_parameters);
        assert!(ec.is_err());

        // This CompactIbqf is valid since it points to a reduced form.
        let valid_compact =
            CompactIbqf::new_unchecked(U128::from_be_hex("00000000000000050000000000000031"));
        let ec = EquivalenceClass::new(valid_compact, &public_parameters);
        assert!(ec.is_ok());

        let representative = *ec.unwrap().representative();
        let target = Ibqf::from_64(49, 5, 17207);
        assert_eq!(representative, target);
    }

    /// The honest control for the tests of issue 708: the generator $h$ of the secp256k1 setup
    /// parameters goes through the same calls.
    #[test]
    fn test_issue_708_control_generator_vartime_equals_constant_time() {
        let setup_parameters = get_setup_parameters_secp256k1();
        let public_parameters = setup_parameters.equivalence_class_public_parameters();
        let h = setup_parameters.h;

        let double = h.double(public_parameters);
        assert_eq!(h.double_vartime(public_parameters), double);
        assert_eq!(h.add_vartime(&h, public_parameters), double);
        assert_eq!(h.add_constant_time(&h, public_parameters), double);
        assert_eq!(
            h.pow_bounded_vartime(&ISSUE_708_CHALLENGE, U128::BITS),
            h.pow_bounded(&ISSUE_708_CHALLENGE, U128::BITS)
        );
    }

    /// Regression test for issue 708: `double_vartime` of a form that [`EquivalenceClass::new`]
    /// accepts must not panic, and must equal the constant-time `double`.
    #[test]
    fn test_issue_708_double_vartime_equals_double() {
        let setup_parameters = get_setup_parameters_secp256k1();
        let public_parameters = setup_parameters.equivalence_class_public_parameters();
        let form = get_issue_708_secp256k1_form();

        assert_eq!(
            form.double_vartime(public_parameters),
            form.double(public_parameters)
        );
    }

    /// Regression test for issue 708: `add_vartime` of a form that [`EquivalenceClass::new`]
    /// accepts with itself must not panic, and must equal the constant-time addition and the
    /// constant-time `double`.
    #[test]
    fn test_issue_708_add_vartime_with_self_equals_add_constant_time() {
        let setup_parameters = get_setup_parameters_secp256k1();
        let public_parameters = setup_parameters.equivalence_class_public_parameters();
        let form = get_issue_708_secp256k1_form();

        let sum = form.add_constant_time(&form, public_parameters);
        assert_eq!(sum, form.double(public_parameters));
        assert_eq!(form.add_vartime(&form, public_parameters), sum);
    }

    /// Regression test for issue 708: `pow_bounded_vartime` of a form that
    /// [`EquivalenceClass::new`] accepts must not panic, and must equal the constant-time
    /// `pow_bounded` with the same exponent.
    #[test]
    fn test_issue_708_pow_bounded_vartime_equals_pow_bounded() {
        let form = get_issue_708_secp256k1_form();

        assert_eq!(
            form.pow_bounded_vartime(&ISSUE_708_CHALLENGE, U128::BITS),
            form.pow_bounded(&ISSUE_708_CHALLENGE, U128::BITS)
        );
    }

    /// Regression test for issue 708: building the encryption key public parameters from a form
    /// that [`EquivalenceClass::new`] accepts must not panic. An error is an acceptable outcome.
    #[test]
    fn test_issue_708_encryption_key_public_parameters_new_does_not_panic() {
        let setup_parameters = get_setup_parameters_secp256k1();
        let form = get_issue_708_secp256k1_form();

        let _ = encryption_key::PublicParameters::new(setup_parameters, form);
    }
}
