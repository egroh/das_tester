use std::time::Instant;

use ::fast_danksharding::icicle_utils::{field::Point, *};
use ::fast_danksharding::{matrix::*, utils::*, *};

use ::fast_danksharding::icicle_utils::field::BaseField;
use ::fast_danksharding::icicle_utils::field::{Scalar, SCALAR_LIMBS};
use ::fast_danksharding::icicle_utils::utils::u64_vec_to_u32_vec;
use kzg::eip_4844::{blob_to_kzg_commitment_rust, compute_blob_kzg_proof_rust, verify_blob_kzg_proof_rust};
use kzg::{FFTSettings, Fr, G1Affine, G1Fp, G1GetFp, KZGSettings, Poly, DAS, G1, G2};


use crate::schemes::DASScheme;
use rust_kzg_blst::types::{
    fr::FsFr,
    g1::FsG1
    ,
    kzg_settings::FsKZGSettings
    ,
};
use rust_kzg_blst::types::fft_settings::FsFFTSettings;

fn u64_to_u32(input: [u64; 6]) -> [u32; 12] {
    input
        .iter()
        .flat_map(|&val| [(val >> 32) as u32, (val & 0xFFFFFFFF) as u32])
        .collect::<Vec<u32>>()
        .try_into()
        .unwrap()
}

pub struct CudaKZG4844 {}
impl DASScheme for CudaKZG4844 {
    fn prove(&self, blobs: &Vec<Vec<FsFr>>, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> (Vec<FsG1>, Vec<FsG1>) {

        let n_rows = blobs.len();
        let n_cols = blobs[0].len();
        let row_fft = FsFFTSettings::new(n_cols.ilog2() as usize + 1).unwrap();
        let col_fft = FsFFTSettings::new(n_rows.ilog2() as usize + 1).unwrap();

        // Step 1: Row-wise FFT (4096 => 8192)
        let mut ext_blobs: Vec<Vec<FsFr>> = blobs
            .into_iter()
            .map(|row| {
                let odds = row_fft.das_fft_extension(&row).unwrap();
                row.into_iter()
                    .zip(odds.into_iter())
                    .flat_map(|(even, odd)| vec![even.clone(), odd]) // Interleave even and odd elements
                    .collect::<Vec<FsFr>>()
            })
            .collect();

        // Step 2: Column-wise FFT (256 => 512)

        // Push empty rows
        for _ in 0..n_rows {
            ext_blobs.push(vec![FsFr::zero(); 2*n_cols])
        }

        // Temporary column vector
        let mut column_vector_tmp = vec![FsFr::zero(); n_rows];

        for i_col in 0..2*n_cols {

            // Collect values in vector
            for i_row in (0..n_rows) {
                column_vector_tmp[i_row] = ext_blobs[i_row][i_col];
            }
            // Expand
            let exp_col = col_fft.das_fft_extension(&*column_vector_tmp).unwrap();
            // Iterate over column and write value in each row
            for i_row in (0..n_rows) {
                ext_blobs[n_rows + i_row][i_col] = exp_col[i_row];
            }
        }

        for i in 0..n_rows {
            for j in 0..n_cols {
                let a = blobs[i][j];
                let b = ext_blobs[i][j*2];
                assert_eq!(a,b);
            }
        }
/*
        let commitments: Vec<FsG1> = ext_blobs
            .iter()
            .map(|blob| blob_to_kzg_commitment_rust(blob, ts).unwrap())
            .collect();
*/


/*
        let proofs: Vec<FsG1> = ext_blobs
            .iter()
            .zip(commitments.iter())
            .map(|(blob, commitment)| compute_blob_kzg_proof_rust(blob, commitment, ts).unwrap())
            .collect();
*/
        let ext_blobs_c: Vec<Scalar> = from_limbs(
            ext_blobs.iter()
                .flat_map(|blob| {
                    blob.iter().flat_map(|element| {
                        element.to_bytes().chunks_exact(4)
                            .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])).collect::<Vec<_>>()
                    })
                })
                .collect(),
            SCALAR_LIMBS,
            Scalar::from_limbs_be
        );

        let d_in: Vec<Scalar> = from_limbs(
            blobs.iter()
                .flat_map(|blob| {
                    blob.iter().flat_map(|element| {
                        element.to_bytes().chunks_exact(4)
                            .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])).collect::<Vec<_>>()
                    })
                })
                .collect(),
            SCALAR_LIMBS,
            Scalar::from_limbs_be
        );

        let N_ROWS = blobs.len();
        let M_POINTS = blobs[0].len();

        // assert_eq!(d_in.len() * SCALAR_LIMBS, N_ROWS * blobs[0].len() / 4);

        let SRS: Vec<icicle_utils::field::Point> = ts.secret_g1.iter().map(|point| {
            icicle_utils::field::Point {
                x: BaseField::from_limbs(&u64_vec_to_u32_vec(&point.x().0.l)),
                y: BaseField::from_limbs(&u64_vec_to_u32_vec(&point.y().0.l)),
                z: BaseField::from_limbs(&u64_vec_to_u32_vec(&point.z().0.l)),
            }
        }).collect();
        let u_set = FsFFTSettings::new(N_ROWS.ilog2() as usize + 1).unwrap();
        let w_set = FsFFTSettings::new(M_POINTS.ilog2() as usize + 1).unwrap();

        let tf_u = from_limbs(u_set.expanded_roots_of_unity.iter().take(N_ROWS)
                                  .flat_map(|element| {
                                      element.to_bytes()
                                          .chunks_exact(4)
                                          .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])).collect::<Vec<_>>()
                                  })
                                  .collect(), SCALAR_LIMBS, Scalar::from_limbs_be);

        let tf_w = from_limbs(w_set.expanded_roots_of_unity.iter().take(M_POINTS)
                                  .flat_map(|element| {
                                      element.to_bytes()
                                          .chunks_exact(4)
                                          .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])).collect::<Vec<_>>()
                                  })
                                  .collect(), SCALAR_LIMBS, Scalar::from_limbs_be);
        /*
        let S: Vec<icicle_utils::field::Point> = ts.secret_g1.iter().map(|point| {
            icicle_utils::field::Point {
                x: BaseField { s: u64_to_u32(point.x().0.l) },
                y: BaseField { s: u64_to_u32(point.y().0.l) },
                z: BaseField { s: u64_to_u32(point.z().0.l) },
            }
        }).collect();
        */

        let S = vec![SRS.clone(); 2].concat();

        let mut q_ = Vec::<Vec<Point>>::new();
        const l: usize = 16;
        // println!("loaded test data, processing...");

        //TODO: branches and many steps can be parallel
        ///////////////////
        let mut c_rows = d_in.clone();
        let pre_time = Instant::now();

        //C_rows = INTT_rows(D_in)
        intt_batch(&mut c_rows, M_POINTS, 0);

        //[s] = SRS 1x4096

        debug_assert!(SRS[0].to_ark_affine().is_on_curve());
        let s_affine: Vec<_> = SRS.iter().map(|p| p.to_affine()).collect();
        // debug_assert!(s_affine[0].to_ark().is_on_curve());
        // println!("pre-branch {:0.3?}", pre_time.elapsed());

        ////////////////////////////////
        // println!("Branch 1");
        ////////////////////////////////
        let br1_time = Instant::now();

        // K0 = MSM_rows(C_rows) (256x1)
        let K0 = msm_batch(&vec![s_affine; N_ROWS].concat(), &c_rows, N_ROWS, 0);
        // println!("K0 {:0.3?}", br1_time.elapsed());


        // B0 = ECINTT_col(K0) N_ROWS x 1 (256x1)
        let mut B0 = K0.clone();
        iecntt_batch(&mut B0, N_ROWS, 0);
        // println!("B0 {:0.3?}", br1_time.elapsed());


        // B1 = MUL_col(B0, [1 u u^2 ...]) N_ROWS x 1 (256x1)
        let mut B1 = B0.clone();
        multp_vec(&mut B1, &tf_u, 0);
        // println!("B1 {:0.3?}", br1_time.elapsed());


        // K1 = ECNTT_col(B1) N_ROWS x 1 (256x1)
        let mut K1 = B1;
        ecntt_batch(&mut K1, N_ROWS, 0);
        // println!("K1 {:0.3?}", br1_time.elapsed());


        // K = [K0, K1]  // 2*N_ROWS x 1 (512x1 commitments)
        let K = [K0, K1].concat();
        // println!("K {:0.3?}", br1_time.elapsed());

        // println!("Branch1 {:0.3?}", br1_time.elapsed());

        ////////////////////////////////
        // println!("Branch 2");
        ////////////////////////////////
        let br2_time = Instant::now();

        // C = INTT_cols(C_rows) 256x4096 col
        let mut C: Vec<_> = rows_to_cols_flatten(&c_rows, M_POINTS);
        intt_batch(&mut C, N_ROWS, 0);
        let C = rows_to_cols_flatten(&C, N_ROWS);
        // println!("C {:0.3?}", br2_time.elapsed());


        // C0 = MUL_cols(C, [1 w w^2 ...]) 256x4096
        let mut C0 = C.clone();
        mult_sc_batch_vec(&mut C0, &tf_w, 0);
        // println!("C0 {:0.3?}", br2_time.elapsed());


        // C2 = MUL_rows(C, [1 u u^2 ...]) 256x4096
        let mut C2 = rows_to_cols_flatten(&C, M_POINTS);
        mult_sc_batch_vec(&mut C2, &tf_u, 0);
        let C2 = rows_to_cols_flatten(&C2, N_ROWS);
        // println!("C2 {:0.3?}", br2_time.elapsed());


        //E0 = NTT_rows(C0) 256x4096
        let mut E0: Vec<_> = C0;
        ntt_batch(&mut E0, M_POINTS, 0);
        // println!("E0 {:0.3?}", br2_time.elapsed());


        //E1 = MUL_rows(E0, [1 u u^2 ...]) 256x4096
        let mut E1 = rows_to_cols_flatten(&E0, M_POINTS);
        mult_sc_batch_vec(&mut E1, &tf_u, 0);
        let E1 = rows_to_cols_flatten(&E1, N_ROWS);
        // println!("E1 {:0.3?}", br2_time.elapsed());


        // E2 = NTT_rows(C2) 256x4096
        let mut E2: Vec<_> = C2;
        ntt_batch(&mut E2, M_POINTS, 0);
        // println!("E2 {:0.3?}", br2_time.elapsed());


        //D_rows = NTT_cols(E0) 256x4096
        let mut D_rows = rows_to_cols_flatten(&E0, M_POINTS);
        ntt_batch(&mut D_rows, N_ROWS, 0);
        let D_rows = rows_to_cols_flatten(&D_rows, N_ROWS);


        // D_both = NTT_cols(E1) 256x4096
        let mut D_both = rows_to_cols_flatten(&E1, M_POINTS);
        ntt_batch(&mut D_both, N_ROWS, 0);
        let D_both = rows_to_cols_flatten(&D_both, N_ROWS);


        // D_cols = NTT_cols(E2) 256x4096
        let mut D_cols = rows_to_cols_flatten(&E2, M_POINTS);
        ntt_batch(&mut D_cols, N_ROWS, 0);
        let D_cols = rows_to_cols_flatten(&D_cols, N_ROWS);


        //D_b4rbo = INTERLEAVE_cols( [D_in; D_cols], [D_rows; D_both] ) 512x8192
        let D_b4rbo = interleave_cols(
            &[
                split_vec_to_matrix(&d_in, M_POINTS),
                split_vec_to_matrix(&D_cols, M_POINTS),
            ]
                .concat(),
            &[
                split_vec_to_matrix(&D_rows, M_POINTS),
                split_vec_to_matrix(&D_both, M_POINTS),
            ]
                .concat(),
        );


        //D = RBO_cols(D_b4rbo) 512x8192
        let D = D_b4rbo
            .iter()
            .map(|row| list_to_reverse_bit_order(row))
            .collect::<Vec<_>>();

        fn ps(s: Scalar) -> u8 {
            (s.s.s[0] & 0xff) as u8
        }

        /*
        let extract_submatrix = |matrix: &[Scalar], i: usize, j: usize, ma_len: usize| -> Vec<Vec<u8>> {
            let size = 8;
            let mut submatrix = Vec::with_capacity(size);
            for k in 0..size {
                let mut row = Vec::with_capacity(size);
                for m in 0..size {
                    let original_index = (i + k) * ma_len + (j + m);
                    row.push(ps(matrix[original_index]));
                }
                submatrix.push(row);
            }

            submatrix
        };

        let extract_submatrix_vec = |matrix: &[Vec<Scalar>], i: usize, j: usize| -> Vec<Vec<u8>> {
            let size = 8;
            let mut submatrix = Vec::with_capacity(size);
            for k in 0..size {
                let mut row = Vec::with_capacity(size);
                for m in 0..size {
                    row.push(ps(matrix[(i + k)][j+m]));
                }
                submatrix.push(row);
            }

            submatrix
        };

        fn print_matrix(matrix: &Vec<Vec<u8>>) {
            for row in matrix {
                for &val in row {
                    print!("{:02x} ", val); // Print each value in hexadecimal format
                }
                println!(); // New line after each row
            }
        }

        fn print_vec(vec: &Vec<FsFr>) {
            for limb in from_limbs(
                        vec.iter().flat_map(|element| {
                            element.to_bytes().chunks_exact(4)
                                .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])).collect::<Vec<_>>()
                        })
                    .collect(),
                SCALAR_LIMBS,
                Scalar::from_limbs_be) {
                let u = ps(limb);
                print!("{:02x} ", u);
            }
            println!();
        }

        let n_rows = blobs.len();
        let n_cols = blobs[0].len();
        let row_fft = FsFFTSettings::new(n_cols.ilog2() as usize + 1).unwrap();
        let col_fft = FsFFTSettings::new(n_rows.ilog2() as usize + 1).unwrap();

        assert_eq!(u_set.expanded_roots_of_unity, col_fft.expanded_roots_of_unity);
        assert_eq!(w_set.expanded_roots_of_unity, row_fft.expanded_roots_of_unity);

        // Step 1: Row-wise FFT (4096 => 8192)
        // Create an empty vector to hold the extended blobs
        let mut ext_blobs: Vec<Vec<FsFr>> = Vec::with_capacity(n_rows);

        // Iterate over each row in blobs
        for i in 0..n_rows {
            let row = blobs[i].clone(); // Clone the current row
            let odds = row_fft.das_fft_extension(&row).unwrap(); // Get the odds via FFT extension

            // Create a new vector for the extended row
            let mut extended_row: Vec<FsFr> = Vec::with_capacity(n_cols * 2);

            // Interleave even and odd elements
            for j in 0..n_cols {
                extended_row.push(row[j]); // Add the even element
                extended_row.push(odds[j]); // Add the odd element
            }

            // Push the extended row into ext_blobs
            ext_blobs.push(extended_row);
        }

        // Step 2: Column-wise FFT (256 => 512)

        // Push empty rows
        for _ in (0..n_rows) {
            ext_blobs.push(vec![FsFr::zero(); 2*n_cols])
        }

        // Temporary column vector
        let mut column_vector_tmp = vec![FsFr::zero(); n_rows];

        for i_col in (0..(2*n_cols)) {

            // Collect values in vector
            for i_row in (0..n_rows) {
                column_vector_tmp[i_row] = ext_blobs[i_row][i_col].clone();
            }
            // Expand
            let exp_col = col_fft.das_fft_extension(&*column_vector_tmp).unwrap();
            // Iterate over column and write value in each row
            for i_row in (0..n_rows) {
                ext_blobs[n_rows + i_row][i_col] = exp_col[i_row];
            }
        }

        for i in (0..n_rows) {
            for j in (0..n_cols) {
                let a = blobs[i][j];
                let b = ext_blobs[i][j*2];
                assert_eq!(a,b);
            }
        }
        /*
                let commitments: Vec<FsG1> = ext_blobs
                    .iter()
                    .map(|blob| blob_to_kzg_commitment_rust(blob, ts).unwrap())
                    .collect();
        */
        let commitments = vec![];


        /*
                let proofs: Vec<FsG1> = ext_blobs
                    .iter()
                    .zip(commitments.iter())
                    .map(|(blob, commitment)| compute_blob_kzg_proof_rust(blob, commitment, ts).unwrap())
                    .collect();
        */
        let ext_blobs_c: Vec<Scalar> = from_limbs(
            (&ext_blobs).iter()
                .flat_map(|blob| {
                    blob.iter().flat_map(|element| {
                        element.to_bytes().chunks_exact(4)
                            .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])).collect::<Vec<_>>()
                    })
                })
                .collect(),
            SCALAR_LIMBS,
            Scalar::from_limbs_be
        );

        for i in (0..n_rows) {
            for j in (0..n_cols) {
                let a = d_in[i * M_POINTS + j];
                let b = D_b4rbo[i][j * 2];
                assert_eq!(a,b);
            }
        }

        for i in (0..n_rows) {
            for j in (0..n_cols) {
                let a = d_in[i * M_POINTS + j];
                let b = ext_blobs_c[i * (M_POINTS*2) + j*2];
                assert_eq!(a,b);
            }
        }

        let c_cuda = extract_submatrix_vec(&D_b4rbo, 0, 0);
        let c_rust = extract_submatrix(&ext_blobs_c, 0, 0, M_POINTS*2);

        println!("rust");
        print_matrix(&c_rust);
        println!("cuda");
        print_matrix(&c_cuda);

        for i in (0..N_ROWS) {
            for j in (0..2*M_POINTS) {
                let a = D_b4rbo[i][j];
                let b = ext_blobs_c[i * (M_POINTS*2) + j];
                assert_eq!(a, b);
            }
        }
        */

        // println!("Branch2 {:0.3?}", br2_time.elapsed());

        ////////////////////////////////
        // println!("Branch 3");

        let D_b4rbo_flat = D_b4rbo.concat();
        let mut d0 = vec![S.clone(); 2 * N_ROWS].concat();
        let mut d1 = vec![Point::infinity(); (2 * N_ROWS) * (2 * M_POINTS / l)];

        ////////////////////////////////
        let br3_time = Instant::now();
        multp_vec(&mut d0, &D_b4rbo_flat, 0);
        // println!("mult batch d0 {:0.3?}", br3_time.elapsed());


        addp_vec(&mut d1, &d0, 2 * N_ROWS, 2 * M_POINTS, l, 0);
        // println!("add batch d0 + d1 {:0.3?}", br3_time.elapsed());


        let mut delta0: Vec<_> = d1;
        //delta0 = ECINTT_row(d1) 1x512
        iecntt_batch(&mut delta0, 2 * N_ROWS, 0);
        // println!("iecntt batch for delta0 {:0.3?}", br3_time.elapsed());


        delta0.chunks_mut(2 * N_ROWS).for_each(|delta0_i| {
            // delta1 = delta0 << 256 1x512
            let delta1_i = [&delta0_i[N_ROWS..], &vec![Point::infinity(); N_ROWS]].concat();
            q_.push(delta1_i);
        });

        let mut delta1: Vec<_> = q_.into_iter().flatten().collect();

        //q[mu] = ECNTT_row(delta1) 1x512
        ecntt_batch(&mut delta1, 2 * N_ROWS, 0);
        // println!("ecntt batch for delta1 {:0.3?}", br3_time.elapsed());

        let q_ = split_vec_to_matrix(&delta1, 2 * N_ROWS);


        // println!("final check");

        let P = q_
            .iter()
            .map(|row| list_to_reverse_bit_order(&row.clone()))
            .collect::<Vec<_>>()
            .to_vec();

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

        (vec![], vec![])
    }

    fn verify(&self, blobs: &Vec<Vec<FsFr>>, commitments: Vec<FsG1>, proofs: Vec<FsG1>, challenge_function: &dyn Fn(&[FsFr], &FsG1) -> FsFr, ts: &FsKZGSettings) -> bool {
        blobs.iter()
            .zip(commitments.iter().zip(proofs.iter()))
            .all(|(blob, (commitment, proof))| {
                verify_blob_kzg_proof_rust(blob, commitment, proof, ts).unwrap()
            })
    }
}