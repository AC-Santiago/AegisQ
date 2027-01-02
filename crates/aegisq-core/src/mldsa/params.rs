//! Parameter sets of ML-DSA, FIPS 204 Table 1.

/// Modulus: 2^23 - 2^13 + 1.
pub const Q: u32 = 8_380_417;

/// Coefficients of a polynomial.
pub const N: usize = 256;

/// Low bits of `t` that the public key drops.
pub const D: u32 = 13;

/// Bits of each coefficient of `t1`: bitlen(Q - 1) - D.
pub const T1_BITS: u32 = 10;

/// Size of the seed that generates a key.
pub const SEED_SIZE: usize = 32;

/// One parameter set. The names are those of FIPS 204.
#[derive(Debug, Clone, Copy)]
pub struct Params {
    /// Rows of the matrix A.
    pub k: usize,
    /// Columns of the matrix A.
    pub l: usize,
    /// Largest coefficient of the secret vectors.
    pub eta: u32,
    /// bitlen(2 * eta).
    pub eta_bits: u32,
    /// Nonzero coefficients of the challenge.
    pub tau: usize,
    /// bitlen(2 * gamma1 - 1): each coefficient of `z` takes these bits.
    pub z_bits: u32,
    /// Low-order rounding range.
    pub gamma2: u32,
    /// Bits of each coefficient of `w1`.
    pub w1_bits: u32,
    /// Most ones that the hint can have.
    pub omega: usize,
    /// lambda / 4: size of the commitment hash.
    pub c_tilde_size: usize,
}

/// ML-DSA-44, NIST category 2.
pub const ML_DSA_44: Params = Params {
    k: 4,
    l: 4,
    eta: 2,
    eta_bits: 3,
    tau: 39,
    z_bits: 18,
    gamma2: (Q - 1) / 88,
    w1_bits: 6,
    omega: 80,
    c_tilde_size: 32,
};

/// ML-DSA-65, NIST category 3.
pub const ML_DSA_65: Params = Params {
    k: 6,
    l: 5,
    eta: 4,
    eta_bits: 4,
    tau: 49,
    z_bits: 20,
    gamma2: (Q - 1) / 32,
    w1_bits: 4,
    omega: 55,
    c_tilde_size: 48,
};

/// ML-DSA-87, NIST category 5.
pub const ML_DSA_87: Params = Params {
    k: 8,
    l: 7,
    eta: 2,
    eta_bits: 3,
    tau: 60,
    z_bits: 20,
    gamma2: (Q - 1) / 32,
    w1_bits: 4,
    omega: 75,
    c_tilde_size: 64,
};

impl Params {
    /// Range of the mask `y`.
    pub const fn gamma1(&self) -> u32 {
        1 << (self.z_bits - 1)
    }

    /// Largest coefficient of c * s1 and c * s2.
    pub const fn beta(&self) -> u32 {
        self.tau as u32 * self.eta
    }

    /// FIPS 204 Algorithm 22: rho || t1.
    pub const fn public_key_size(&self) -> usize {
        32 + 32 * self.k * T1_BITS as usize
    }

    /// FIPS 204 Algorithm 24: rho || K || tr || s1 || s2 || t0.
    pub const fn secret_key_size(&self) -> usize {
        128 + 32 * ((self.k + self.l) * self.eta_bits as usize + self.k * D as usize)
    }

    /// FIPS 204 Algorithm 26: c_tilde || z || h.
    pub const fn signature_size(&self) -> usize {
        self.c_tilde_size + 32 * self.l * self.z_bits as usize + self.omega + self.k
    }
}
