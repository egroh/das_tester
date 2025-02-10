use ::fast_danksharding::icicle_utils::{field::Point, *};
use ::fast_danksharding::{matrix::*, utils::*, *};

use blst::{blst_fp, blst_p1};
use ::fast_danksharding::icicle_utils::field::BaseField;
use ::fast_danksharding::icicle_utils::field::{Scalar, SCALAR_LIMBS};
use ::fast_danksharding::icicle_utils::utils::u64_vec_to_u32_vec;
use kzg::{FFTSettings, Fr, G1GetFp, KZGSettings, Poly, G1};


use crate::network::SizeMetrics;
use crate::schemes::rust_kzg_eip4844::FsFrShardedBlobs;
use crate::schemes::{rust_kzg_eip4844, DASScheme};
use rust_kzg_blst::types::fft_settings::FsFFTSettings;
use rust_kzg_blst::types::{
    fr::FsFr,
    g1::FsG1
    ,
    kzg_settings::FsKZGSettings
    ,
};
use stir::ark_std::iterable::Iterable;

pub struct CudaKZG4844 {}
impl DASScheme<FsFrShardedBlobs> for CudaKZG4844 {
    fn prove(&self, blobs: &Vec<Vec<FsFr>>, _challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> (Vec<FsG1>, Vec<FsG1>, FsFrShardedBlobs) {

        let d_in: Vec<Scalar> = from_limbs(
            blobs.iter()
                .flat_map(|blob| {
                    blob.iter().flat_map(|element| {
                        element.to_bytes().chunks_exact(4)
                            //.map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])).collect::<Vec<_>>()
                            .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])).collect::<Vec<_>>()
                    })
                })
                .collect(),
            SCALAR_LIMBS,
            Scalar::from_limbs_be
        );

        let n_rows = blobs.len();
        let m_points = blobs[0].len();

        // assert_eq!(d_in.len() * SCALAR_LIMBS, N_ROWS * blobs[0].len() / 4);

        let srs: Vec<Point> = ts.secret_g1.iter().map(|point| {
            Point {
                x: BaseField::from_limbs(&u64_vec_to_u32_vec(&point.x().0.l)),
                y: BaseField::from_limbs(&u64_vec_to_u32_vec(&point.y().0.l)),
                z: BaseField::from_limbs(&u64_vec_to_u32_vec(&point.z().0.l)),
            }
        }).collect();
        // SRS must be the length of the blob length, therefore we resize as necessary.
        // Note that this breaks the calculation
        let srs = resize_to_power_of_two(srs, m_points);

        let u_set = FsFFTSettings::new(n_rows.ilog2() as usize + 1).unwrap();
        let w_set = FsFFTSettings::new(m_points.ilog2() as usize + 1).unwrap();

        let tf_u = from_limbs(u_set.expanded_roots_of_unity.iter().take(n_rows)
                                  .flat_map(|element| {
                                      element.to_bytes()
                                          .chunks_exact(4)
                                          .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])).collect::<Vec<_>>()
                                  })
                                  .collect(), SCALAR_LIMBS, Scalar::from_limbs_be);

        let tf_w = from_limbs(w_set.expanded_roots_of_unity.iter().take(m_points)
                                  .flat_map(|element| {
                                      element.to_bytes()
                                          .chunks_exact(4)
                                          .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])).collect::<Vec<_>>()
                                  })
                                  .collect(), SCALAR_LIMBS, Scalar::from_limbs_be);


        // make s simply the srs concatenated with itself, this is definitely wrong but allows us to make some computations
        let s = vec![srs.clone(); 2].concat();

        let mut q_ = Vec::<Vec<Point>>::new();
        const L: usize = 16;
        // println!("loaded test data, processing...");

        //TODO: branches and many steps can be parallel
        ///////////////////
        let mut c_rows = d_in.clone();
        // let pre_time = Instant::now();

        //C_rows = INTT_rows(D_in)
        intt_batch(&mut c_rows, m_points, 0);

        //[s] = SRS 1x4096

        debug_assert!(srs[0].to_ark_affine().is_on_curve());
        let s_affine: Vec<_> = srs.iter().map(|p| p.to_affine()).collect();
        // debug_assert!(s_affine[0].to_ark().is_on_curve());
        // println!("pre-branch {:0.3?}", pre_time.elapsed());

        ////////////////////////////////
        // println!("Branch 1");
        ////////////////////////////////
        // let br1_time = Instant::now();

        // K0 = MSM_rows(C_rows) (256x1)
        let k0 = msm_batch(&vec![s_affine; n_rows].concat(), &c_rows, n_rows, 0);
        // println!("K0 {:0.3?}", br1_time.elapsed());


        // B0 = ECINTT_col(K0) N_ROWS x 1 (256x1)
        let mut b0 = k0.clone();
        iecntt_batch(&mut b0, n_rows, 0);
        // println!("B0 {:0.3?}", br1_time.elapsed());


        // B1 = MUL_col(B0, [1 u u^2 ...]) N_ROWS x 1 (256x1)
        let mut b1 = b0.clone();
        multp_vec(&mut b1, &tf_u, 0);
        // println!("B1 {:0.3?}", br1_time.elapsed());


        // K1 = ECNTT_col(B1) N_ROWS x 1 (256x1)
        let mut k1 = b1;
        ecntt_batch(&mut k1, n_rows, 0);
        // println!("K1 {:0.3?}", br1_time.elapsed());


        // K = [K0, K1]  // 2*N_ROWS x 1 (512x1 commitments)
        let k = [k0, k1].concat();
        // println!("K {:0.3?}", br1_time.elapsed());

        // println!("Branch1 {:0.3?}", br1_time.elapsed());

        ////////////////////////////////
        // println!("Branch 2");
        ////////////////////////////////
        // let br2_time = Instant::now();

        // C = INTT_cols(C_rows) 256x4096 col
        let mut c: Vec<_> = rows_to_cols_flatten(&c_rows, m_points);
        intt_batch(&mut c, n_rows, 0);
        let c = rows_to_cols_flatten(&c, n_rows);
        // println!("C {:0.3?}", br2_time.elapsed());


        // C0 = MUL_cols(C, [1 w w^2 ...]) 256x4096
        let mut c0 = c.clone();
        mult_sc_batch_vec(&mut c0, &tf_w, 0);
        // println!("C0 {:0.3?}", br2_time.elapsed());


        // C2 = MUL_rows(C, [1 u u^2 ...]) 256x4096
        let mut c2 = rows_to_cols_flatten(&c, m_points);
        mult_sc_batch_vec(&mut c2, &tf_u, 0);
        let c2 = rows_to_cols_flatten(&c2, n_rows);
        // println!("C2 {:0.3?}", br2_time.elapsed());


        //E0 = NTT_rows(C0) 256x4096
        let mut e0: Vec<_> = c0;
        ntt_batch(&mut e0, m_points, 0);
        // println!("E0 {:0.3?}", br2_time.elapsed());


        //E1 = MUL_rows(E0, [1 u u^2 ...]) 256x4096
        let mut e1 = rows_to_cols_flatten(&e0, m_points);
        mult_sc_batch_vec(&mut e1, &tf_u, 0);
        let e1 = rows_to_cols_flatten(&e1, n_rows);
        // println!("E1 {:0.3?}", br2_time.elapsed());


        // E2 = NTT_rows(C2) 256x4096
        let mut e2: Vec<_> = c2;
        ntt_batch(&mut e2, m_points, 0);
        // println!("E2 {:0.3?}", br2_time.elapsed());


        //D_rows = NTT_cols(E0) 256x4096
        let mut d_rows = rows_to_cols_flatten(&e0, m_points);
        ntt_batch(&mut d_rows, n_rows, 0);
        let d_rows = rows_to_cols_flatten(&d_rows, n_rows);


        // D_both = NTT_cols(E1) 256x4096
        let mut d_both = rows_to_cols_flatten(&e1, m_points);
        ntt_batch(&mut d_both, n_rows, 0);
        let d_both = rows_to_cols_flatten(&d_both, n_rows);


        // d_cols = NTT_cols(E2) 256x4096
        let mut d_cols = rows_to_cols_flatten(&e2, m_points);
        ntt_batch(&mut d_cols, n_rows, 0);
        let d_cols = rows_to_cols_flatten(&d_cols, n_rows);


        //d_b4rbo = INTERLEAVE_cols( [D_in; d_cols], [D_rows; D_both] ) 512x8192
        let d_b4rbo = interleave_cols(
            &[
                split_vec_to_matrix(&d_in, m_points),
                split_vec_to_matrix(&d_cols, m_points),
            ]
                .concat(),
            &[
                split_vec_to_matrix(&d_rows, m_points),
                split_vec_to_matrix(&d_both, m_points),
            ]
                .concat(),
        );


        //D = RBO_cols(d_b4rbo) 512x8192
        let d = d_b4rbo
            .iter()
            .map(|row| list_to_reverse_bit_order(row))
            .collect::<Vec<_>>();


        // println!("Branch2 {:0.3?}", br2_time.elapsed());

        ////////////////////////////////
        // println!("Branch 3");

        let d_b4rbo_flat = d_b4rbo.concat();
        let mut d0 = vec![s.clone(); 2 * n_rows].concat();
        let mut d1 = vec![Point::infinity(); (2 * n_rows) * (2 * m_points / L)];

        ////////////////////////////////
        // let br3_time = Instant::now();
        multp_vec(&mut d0, &d_b4rbo_flat, 0);
        // println!("mult batch d0 {:0.3?}", br3_time.elapsed());


        addp_vec(&mut d1, &d0, 2 * n_rows, 2 * m_points, L, 0);
        // println!("add batch d0 + d1 {:0.3?}", br3_time.elapsed());


        let mut delta0: Vec<_> = d1;
        //delta0 = ECINTT_row(d1) 1x512
        iecntt_batch(&mut delta0, 2 * n_rows, 0);
        // println!("iecntt batch for delta0 {:0.3?}", br3_time.elapsed());


        delta0.chunks_mut(2 * n_rows).for_each(|delta0_i| {
            // delta1 = delta0 << 256 1x512
            let delta1_i = [&delta0_i[n_rows..], &vec![Point::infinity(); n_rows]].concat();
            q_.push(delta1_i);
        });

        let mut delta1: Vec<_> = q_.into_iter().flatten().collect();

        //q[mu] = ECNTT_row(>) 1x512
        ecntt_batch(&mut delta1, 2 * n_rows, 0);
        // println!("ecntt batch for delta1 {:0.3?}", br3_time.elapsed());

        let q_ = split_vec_to_matrix(&delta1, 2 * n_rows);


        // println!("final check");

        /* Bitorder reversing unnecessary?
        let p = q_
            .iter()
            .map(|row| list_to_reverse_bit_order(&row.clone()))
            .collect::<Vec<_>>()
            .to_vec();
        */


        //final assertion
        // println!("Branch3 {:0.3?}", br3_time.elapsed());
        /*
        assert_eq!(
            P,
            get_debug_data_points_xy1("P.csv", 2 * N_ROWS, 2 * N_ROWS)
        );
        */
//        assert_ne!(P[12][23], Point::zero()); //dummy check
        // println!("success !!!", );

        let k_out = points_to_fsg1(k);
        let p_out = points_to_fsg1(delta1);
        let d_out = d.iter().map(|row| scalars_to_fsfrs(row)).collect();

        //TODO the code above does not work properly, we therefore replace all results with identity
        let k_out_id = k_out.iter().map(|_| FsG1::identity()).collect::<Vec<_>>()
            .to_vec();
        let p_out_id = p_out.iter().map(|_| FsG1::identity()).collect::<Vec<_>>()
            .to_vec();

        (k_out_id, p_out_id, FsFrShardedBlobs { content: d_out})
    }

    fn verify(&self, commitments: Vec<FsG1>, proofs: Vec<FsG1>, sharded_data: &FsFrShardedBlobs, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> bool {
        rust_kzg_eip4844::verify(commitments, proofs, &sharded_data.content, challenge_function, ts)
    }

    fn size_metrics(&self, commitments: &Vec<FsG1>, proofs: &Vec<FsG1>, sharded_data: &FsFrShardedBlobs) -> SizeMetrics {
        rust_kzg_eip4844::size_metrics(commitments, proofs, sharded_data)
    }
}

fn resize_to_power_of_two<T: Clone>(mut arr: Vec<T>, target_len: usize) -> Vec<T> {
    assert!(target_len.is_power_of_two(), "Target length must be a power of two");

    while arr.len() < target_len {
        arr = [arr.clone(), arr.clone()].concat(); // Double the length
    }

    while arr.len() > target_len {
        arr.truncate(arr.len() / 2); // Halve the length
    }

    arr
}

/// Convert a slice of `Scalar` into a flat `Vec<FsFr>`.
///
/// Each `Scalar` is converted by:
///   1) Getting its little-endian limbs (`scalar.limbs()`).
///   2) Reversing them to obtain big-endian order.
///   3) Converting each `u32` to 4 big-endian bytes.
///   4) Concatenating into 32 bytes and calling `FsFr::from_bytes`.
pub fn scalars_to_fsfrs(scalars: &[Scalar]) -> Vec<FsFr> {
    scalars
        .iter()
        .map(|scalar| {
            // 1) limbs() -> little-endian
            let mut le_limbs = scalar.limbs();

            // 2) Reverse them to get big-endian
            le_limbs.reverse();

            // 3) Convert each `u32` to big-endian bytes, flatten to 32 bytes
            let bytes = le_limbs
                .iter()
                .flat_map(|limb| limb.to_be_bytes().into_iter())  // 4 bytes each
                .collect::<Vec<u8>>(); // => 32 bytes total

            // 4) Convert the 32 bytes back to `FsFr`
            FsFr::from_bytes(&bytes)
                .expect("Invalid scalar bytes for FsFr")
        })
        .collect()
}

fn regroup_fsfrs(fsfrs: Vec<FsFr>, blob_size: usize) -> Vec<Vec<FsFr>> {
    fsfrs
        .chunks(blob_size)
        .map(|chunk| chunk.to_vec())
        .collect()
}

/// Re-chunk `[u32; 12]` back into `[u64; 6]`.
///
/// This is the inverse of whatever `u64_vec_to_u32_vec(...)` was doing:
///  - If that pushed `(x as u32)` first, then `((x >> 32) as u32)` second,
///    we must do the reverse here.
fn u32_limbs_to_u64_array(limbs_32: &[u32; 12]) -> [u64; 6] {
    let mut limbs_64 = [0u64; 6];
    for i in 0..6 {
        let lo = limbs_32[2 * i] as u64;
        let hi = limbs_32[2 * i + 1] as u64;
        limbs_64[i] = lo | (hi << 32);
    }
    limbs_64
}

/// Convert a slice of `Point {x,y,z}` into a `Vec<FsG1>`.
pub fn points_to_fsg1(points: Vec<Point>) -> Vec<FsG1> {
    points
        .iter()
        .map(|pt| {
            // Each base field has 12 x u32 => convert to 6 x u64
            let x64 = u32_limbs_to_u64_array(&pt.x.s);
            let y64 = u32_limbs_to_u64_array(&pt.y.s);
            let z64 = u32_limbs_to_u64_array(&pt.z.s);

            // Fill in the blst_fp fields
            let px = blst_fp { l: x64 };
            let py = blst_fp { l: y64 };
            let pz = blst_fp { l: z64 };

            // Construct the projective point
            let p1 = blst_p1 { x: px, y: py, z: pz };
            FsG1(p1)
        })
        .collect()
}