use ark_crypto_primitives::merkle_tree::{Config, LeafParam, TwoToOneParam};
use ark_crypto_primitives::sponge::CryptographicSponge;
use ark_ff::FftField;
use derivative::Derivative;
use std::fmt::Display;
use std::marker::PhantomData;
use bincode::{Decode, Encode};
use ark_crypto_primitives::merkle_tree::Config as ArkMerkleConfig;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use bincode::error::{DecodeError, EncodeError};

#[derive(Debug, Clone, Copy, Encode, Decode)]
pub enum SoundnessType {
    Provable,
    Conjecture,
}

#[derive(Derivative)]
#[derivative(Debug, Clone(bound = ""))]
pub struct Parameters<F, MerkleConfig, FSConfig>
where
    F: FftField,
    MerkleConfig: Config,
    FSConfig: CryptographicSponge,
    FSConfig::Config: Clone,
{
    // The targeted security level of the whole construction
    pub security_level: usize,

    // The targeted security level of the protocol
    pub protocol_security_level: usize,

    pub starting_degree: usize,
    pub stopping_degree: usize,
    pub folding_factor: usize,

    // log_inv_rate
    pub starting_rate: usize,

    pub soundness_type: SoundnessType,

    // Merkle tree parameters
    #[derivative(Debug = "ignore")]
    pub leaf_hash_params: LeafParam<MerkleConfig>,
    #[derivative(Debug = "ignore")]
    pub two_to_one_params: TwoToOneParam<MerkleConfig>,

    // FiatShamir parameters
    #[derivative(Debug = "ignore")]
    pub fiat_shamir_config: FSConfig::Config,

    #[derivative(Debug = "ignore")]
    pub _field: PhantomData<F>,
}

impl<F, MerkleConfig, FSConfig> Parameters<F, MerkleConfig, FSConfig>
where
    F: FftField,
    MerkleConfig: Config,
    FSConfig: CryptographicSponge,
    FSConfig::Config: Clone,
{
    pub(crate) fn repetitions(&self, log_inv_rate: usize) -> usize {
        let constant = match self.soundness_type {
            SoundnessType::Provable => 2,
            SoundnessType::Conjecture => 1,
        };
        ((constant * self.protocol_security_level) as f64 / log_inv_rate as f64).ceil() as usize
    }

    pub(crate) fn pow_bits(&self, log_inv_rate: usize) -> usize {
        let repetitions = self.repetitions(log_inv_rate);
        // TODO: This will change with eta
        let scaling_factor = match self.soundness_type {
            SoundnessType::Provable => 2.,
            SoundnessType::Conjecture => 1.,
        };
        let achieved_security_bits = (log_inv_rate as f64 / scaling_factor) * repetitions as f64;
        let remaining_security_bits = self.security_level as f64 - achieved_security_bits;

        if remaining_security_bits <= 0. {
            0
        } else {
            remaining_security_bits.ceil() as usize
        }
    }
}

impl<F, MerkleConfig, FSConfig> Display for Parameters<F, MerkleConfig, FSConfig>
where
    F: FftField,
    MerkleConfig: Config,
    FSConfig: CryptographicSponge,
    FSConfig::Config: Clone,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let starting_degree_log = (self.starting_degree as f64).log2() as usize;
        let stopping_degree_log = (self.stopping_degree as f64).log2() as usize;

        writeln!(
            f,
            "Targeting {}-bits of security - protocol running at {}-bits - soundness: {:?}",
            self.security_level, self.protocol_security_level, self.soundness_type
        )?;
        writeln!(
            f,
            "Starting degree: 2^{}, stopping_degree: 2^{}",
            starting_degree_log, stopping_degree_log
        )?;
        writeln!(
            f,
            "Starting rate: 2^-{}, folding_factor: {}",
            self.starting_rate, self.folding_factor
        )
    }
}

impl<F, MerkleConfig, FSConfig> Encode for Parameters<F, MerkleConfig, FSConfig>
where
    F: FftField,
    MerkleConfig: ArkMerkleConfig,
    FSConfig: CryptographicSponge,
    FSConfig::Config: Clone + Encode,
    LeafParam<MerkleConfig>: CanonicalSerialize + CanonicalDeserialize + Clone,
    TwoToOneParam<MerkleConfig>: CanonicalSerialize + CanonicalDeserialize + Clone,
    SoundnessType: Encode,
{
    fn encode<E: bincode::enc::Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.security_level.encode(encoder)?;
        self.protocol_security_level.encode(encoder)?;
        self.starting_degree.encode(encoder)?;
        self.stopping_degree.encode(encoder)?;
        self.folding_factor.encode(encoder)?;
        self.starting_rate.encode(encoder)?;
        self.soundness_type.encode(encoder)?;

        // Serialize arkworks params to bytes, then encode bytes
        let mut leaf_params_bytes = Vec::new();
        self.leaf_hash_params.serialize_compressed(&mut leaf_params_bytes)
            .map_err(|e| EncodeError::OtherString(format!("Leaf hash params serialization failed: {}", e)))?;
        leaf_params_bytes.encode(encoder)?;

        let mut tto_params_bytes = Vec::new();
        self.two_to_one_params.serialize_compressed(&mut tto_params_bytes)
            .map_err(|e| EncodeError::OtherString(format!("Two-to-one hash params serialization failed: {}", e)))?;
        tto_params_bytes.encode(encoder)?;

        self.fiat_shamir_config.encode(encoder)?;
        // _field is PhantomData, no need to encode
        Ok(())
    }
}

// Implement Decode for your StirParameters struct
impl<F, MerkleConfig, FSConfig, Context> Decode<Context> for Parameters<F, MerkleConfig, FSConfig>
where
    F: FftField,
    MerkleConfig: ArkMerkleConfig,
    FSConfig: CryptographicSponge,
    FSConfig::Config: Clone + Decode<Context>,
    LeafParam<MerkleConfig>: CanonicalSerialize + CanonicalDeserialize + Clone,
    TwoToOneParam<MerkleConfig>: CanonicalSerialize + CanonicalDeserialize + Clone,
    SoundnessType: Decode<Context>,
{
    fn decode<D: bincode::de::Decoder<Context = Context>>(decoder: &mut D) -> Result<Self, DecodeError> {
        let security_level = usize::decode(decoder)?;
        let protocol_security_level = usize::decode(decoder)?;
        let starting_degree = usize::decode(decoder)?;
        let stopping_degree = usize::decode(decoder)?;
        let folding_factor = usize::decode(decoder)?;
        let starting_rate = usize::decode(decoder)?;
        let soundness_type = SoundnessType::decode(decoder)?;

        let leaf_params_bytes: Vec<u8> = Decode::decode(decoder)?;
        let leaf_hash_params = LeafParam::<MerkleConfig>::deserialize_compressed(&leaf_params_bytes[..])
            .map_err(|e| DecodeError::OtherString(format!("Leaf hash params deserialization failed: {}", e)))?;

        let tto_params_bytes: Vec<u8> = Decode::decode(decoder)?;
        let two_to_one_params = TwoToOneParam::<MerkleConfig>::deserialize_compressed(&tto_params_bytes[..])
            .map_err(|e| DecodeError::OtherString(format!("Two-to-one hash params deserialization failed: {}", e)))?;

        let fiat_shamir_config = FSConfig::Config::decode(decoder)?;

        Ok(Self {
            security_level,
            protocol_security_level,
            starting_degree,
            stopping_degree,
            folding_factor,
            starting_rate,
            soundness_type,
            leaf_hash_params,
            two_to_one_params,
            fiat_shamir_config,
            _field: std::marker::PhantomData,
        })
    }
}