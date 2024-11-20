use std::marker::PhantomData;

use ark_crypto_primitives::{
    merkle_tree::Config,
    sponge::{Absorb, CryptographicSponge},
};
use ark_ff::{FftField, PrimeField};

use crate::{ldt::LowDegreeTest, parameters::Parameters};

pub mod frida;
