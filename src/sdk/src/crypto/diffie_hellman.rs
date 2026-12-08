/* This file is part of DarkFi (https://dark.fi)
 *
 * Copyright (C) 2020-2026 Dyne.org foundation
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

use blake2b_simd::{Hash as Blake2bHash, Params as Blake2bParams};
use pasta_curves::{glv::Table, group::GroupEncoding};

use super::{util::fp_mod_fv, PublicKey, SecretKey};
use crate::error::ContractError;

pub const KDF_SAPLING_PERSONALIZATION: &[u8; 16] = b"DarkFiSaplingKDF";

/// Sapling key agreement for note encryption.
/// Implements section 5.4.4.3 of the Zcash Protocol Specification
pub fn sapling_ka_agree(esk: &SecretKey, pk_d: &PublicKey) -> Result<PublicKey, ContractError> {
    let esk_s = fp_mod_fv(esk.inner());
    // GLV splits esk_s into two half-width scalars over the curve endomorphism, so the
    // ladder needs about half the doublings of a plain windowed NAF and gives the same
    // point. As with the windowed NAF, control flow depends only on esk_s, never on
    // pk_d. Decrypting notes is an amortized operation, so you want successful
    // rare-case note decryptions to be indistinguishable from the usual case.
    PublicKey::try_from(Table::new(&pk_d.inner()).mul(&esk_s))
}

/// Sapling KDF for note encryption.
pub fn kdf_sapling(dhsecret: &PublicKey, epk: &PublicKey) -> Blake2bHash {
    // The P.to_bytes() for P ∈ ℙₚ function used on affine curves it not perfectly constant time,
    // but it's close enough. The function returns 0 when P = ∞ is the identity which is the
    // edge case but almost never occurs.
    Blake2bParams::new()
        .hash_length(32)
        .personal(KDF_SAPLING_PERSONALIZATION)
        .to_state()
        .update(&dhsecret.inner().to_bytes())
        .update(&epk.inner().to_bytes())
        .finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use rand::rngs::OsRng;

    #[test]
    fn sapling_ka_agree_matches_scalar_multiplication() {
        for _ in 0..64 {
            let esk = Keypair::random(&mut OsRng);
            let pk_d = Keypair::random(&mut OsRng).public;
            let expected = pk_d.inner() * fp_mod_fv(esk.secret.inner());
            assert_eq!(sapling_ka_agree(&esk.secret, &pk_d).unwrap().inner(), expected);
            // Both sides of the exchange reach the same secret.
            let pk_e = esk.public;
            let shared = sapling_ka_agree(&esk.secret, &pk_d).unwrap();
            let pk_d_secret = Keypair::random(&mut OsRng);
            let a = sapling_ka_agree(&esk.secret, &pk_d_secret.public).unwrap();
            let b = sapling_ka_agree(&pk_d_secret.secret, &pk_e).unwrap();
            assert_eq!(a, b);
            assert_ne!(shared.inner(), pk_d.inner());
        }
    }
}
