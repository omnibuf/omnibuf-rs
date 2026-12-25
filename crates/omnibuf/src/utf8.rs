//! Strict RFC 3629 UTF-8 validation with SIMD acceleration.
//!
//! Uses overlapping register-width ASCII fast paths for short strings (`<= 16` bytes),
//! wide SIMD ASCII scanning (`aarch64` NEON, `x86_64` AVX2/SSSE3/SSE2), and the
//! Keiser-Lemire lookup-table SIMD algorithm for non-ASCII multi-byte UTF-8 sequences.

/// Keiser-Lemire UTF-8 lookup tables (16-byte NEON `VTBL` / x86 `PSHUFB`).
#[cfg(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    target_arch = "x86_64"
))]
const UTF8_B1_HI_16: [u8; 16] = [
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, // 0x0_..0x7_ (ASCII)
    0x80, 0x80, 0x80, 0x80, // 0x8_..0xB_ (continuation)
    0x21, 0x01, // 0xC_, 0xD_ (2-byte lead)
    0x15, // 0xE_ (3-byte lead)
    0x49, // 0xF_ (4-byte lead)
];

#[cfg(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    target_arch = "x86_64"
))]
const UTF8_B1_LO_16: [u8; 16] = [
    0xE7, 0xA3, 0x83, 0x83, 0x8B, 0xCB, 0xCB, 0xCB, // _0.._7
    0xCB, 0xCB, 0xCB, 0xCB, 0xCB, 0xDB, 0xCB, 0xCB, // _8.._F
];

#[cfg(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    target_arch = "x86_64"
))]
const UTF8_B2_HI_16: [u8; 16] = [
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, // 0x0_..0x7_ (ASCII)
    0xE6, 0xAE, 0xBA, 0xBA, // 0x8_..0xB_ (continuation)
    0x01, 0x01, 0x01, 0x01, // 0xC_..0xF_ (lead)
];

#[cfg(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    target_arch = "x86_64"
))]
const UTF8_INCOMPLETE_16: [u8; 16] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xEF, 0xDF, 0xBF,
];

/// Duplicated 32-byte Keiser-Lemire tables for AVX2 256-bit `VPSHUFB`.
#[cfg(target_arch = "x86_64")]
const UTF8_B1_HI_32: [u8; 32] = [
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x80, 0x80, 0x80, 0x80, 0x21, 0x01, 0x15, 0x49,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x80, 0x80, 0x80, 0x80, 0x21, 0x01, 0x15, 0x49,
];

#[cfg(target_arch = "x86_64")]
const UTF8_B1_LO_32: [u8; 32] = [
    0xE7, 0xA3, 0x83, 0x83, 0x8B, 0xCB, 0xCB, 0xCB, 0xCB, 0xCB, 0xCB, 0xCB, 0xCB, 0xDB, 0xCB, 0xCB,
    0xE7, 0xA3, 0x83, 0x83, 0x8B, 0xCB, 0xCB, 0xCB, 0xCB, 0xCB, 0xCB, 0xCB, 0xCB, 0xDB, 0xCB, 0xCB,
];

#[cfg(target_arch = "x86_64")]
const UTF8_B2_HI_32: [u8; 32] = [
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0xE6, 0xAE, 0xBA, 0xBA, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0xE6, 0xAE, 0xBA, 0xBA, 0x01, 0x01, 0x01, 0x01,
];

#[cfg(target_arch = "x86_64")]
const UTF8_INCOMPLETE_32: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xEF, 0xDF, 0xBF,
];

/// Fast UTF-8 validator returning `bool` (single register, no 32-byte `Result` `sret`).
#[inline]
pub(crate) fn is_valid_utf8(b: &[u8]) -> bool {
    let n = b.len();
    let ptr = b.as_ptr();
    if n <= 16 {
        if n >= 8 {
            // SAFETY: `n >= 8`, so both 0..8 and (n-8)..n are in bounds.
            let (lo, hi) = unsafe {
                (
                    core::ptr::read_unaligned(ptr.cast::<u64>()),
                    core::ptr::read_unaligned(ptr.add(n - 8).cast::<u64>()),
                )
            };
            if ((lo | hi) & 0x8080_8080_8080_8080) == 0 {
                return true;
            }
        } else if n >= 4 {
            // SAFETY: `n >= 4`, so both 0..4 and (n-4)..n are in bounds.
            let (lo, hi) = unsafe {
                (
                    core::ptr::read_unaligned(ptr.cast::<u32>()),
                    core::ptr::read_unaligned(ptr.add(n - 4).cast::<u32>()),
                )
            };
            if ((lo | hi) & 0x8080_8080) == 0 {
                return true;
            }
        } else if n > 0 {
            // SAFETY: `1 <= n <= 3`, so indices `0`, `n >> 1`, and `n - 1` are in bounds.
            let bits = unsafe { *ptr | *ptr.add(n >> 1) | *ptr.add(n - 1) };
            if bits < 0x80 {
                return true;
            }
        } else {
            return true;
        }
        return is_valid_utf8_scalar(b);
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vld1q_u8, vmaxvq_u8, vorrq_u8};
        if n <= 32 {
            // SAFETY: `n >= 17`, so both `0..16` and `(n-16)..n` are within `b`.
            let max = unsafe {
                let v0 = vld1q_u8(ptr);
                let v1 = vld1q_u8(ptr.add(n - 16));
                vmaxvq_u8(vorrq_u8(v0, v1))
            };
            if max < 0x80 {
                return true;
            }
            return is_valid_utf8_simd_neon(b);
        }
        if n <= 64 {
            // SAFETY: `n >= 33`, so 0..16, 16..32, (n-32)..(n-16), and (n-16)..n are within `b`.
            let max = unsafe {
                let v0 = vld1q_u8(ptr);
                let v1 = vld1q_u8(ptr.add(16));
                let v2 = vld1q_u8(ptr.add(n - 32));
                let v3 = vld1q_u8(ptr.add(n - 16));
                vmaxvq_u8(vorrq_u8(vorrq_u8(v0, v1), vorrq_u8(v2, v3)))
            };
            if max < 0x80 {
                return true;
            }
            return is_valid_utf8_simd_neon(b);
        }
        is_valid_utf8_long_neon(b)
    }

    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128};
        if n <= 32 {
            // SAFETY: SSE2 is baseline on x86_64 and `n >= 17`, so `0..16` and `(n-16)..n` are in bounds.
            let mask = unsafe {
                let v0 = _mm_loadu_si128(ptr.cast::<__m128i>());
                let v1 = _mm_loadu_si128(ptr.add(n - 16).cast::<__m128i>());
                _mm_movemask_epi8(_mm_or_si128(v0, v1))
            };
            if mask == 0 {
                return true;
            }
            return is_valid_utf8_non_ascii_x86_64(b);
        }
        is_valid_utf8_long_x86_64(b)
    }

    #[cfg(not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        target_arch = "x86_64"
    )))]
    {
        if n <= 32 {
            let w0 = u64::from_le_bytes(b[..8].try_into().unwrap());
            let w1 = u64::from_le_bytes(b[8..16].try_into().unwrap());
            let w2 = u64::from_le_bytes(b[n - 16..n - 8].try_into().unwrap());
            let w3 = u64::from_le_bytes(b[n - 8..n].try_into().unwrap());
            if ((w0 | w1 | w2 | w3) & 0x8080_8080_8080_8080) == 0 {
                return true;
            }
            return is_valid_utf8_scalar(b);
        }
        is_valid_utf8_long_swar(b)
    }
}

#[cold]
#[inline(never)]
fn is_valid_utf8_scalar(b: &[u8]) -> bool {
    core::str::from_utf8(b).is_ok()
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline(never)]
fn is_valid_utf8_long_neon(b: &[u8]) -> bool {
    use core::arch::aarch64::{vld1q_u8, vmaxvq_u8, vorrq_u8};
    let n = b.len();
    let ptr = b.as_ptr();
    let mut i = 0usize;

    // 256-byte unrolled NEON ASCII scan (1 horizontal max per 256 bytes).
    while i + 256 <= n {
        // SAFETY: `i + 256 <= n`, so all sixteen 16-byte loads are in bounds.
        let max = unsafe {
            let p = ptr.add(i);
            let a0 = vorrq_u8(
                vorrq_u8(vld1q_u8(p), vld1q_u8(p.add(16))),
                vorrq_u8(vld1q_u8(p.add(32)), vld1q_u8(p.add(48))),
            );
            let a1 = vorrq_u8(
                vorrq_u8(vld1q_u8(p.add(64)), vld1q_u8(p.add(80))),
                vorrq_u8(vld1q_u8(p.add(96)), vld1q_u8(p.add(112))),
            );
            let a2 = vorrq_u8(
                vorrq_u8(vld1q_u8(p.add(128)), vld1q_u8(p.add(144))),
                vorrq_u8(vld1q_u8(p.add(160)), vld1q_u8(p.add(176))),
            );
            let a3 = vorrq_u8(
                vorrq_u8(vld1q_u8(p.add(192)), vld1q_u8(p.add(208))),
                vorrq_u8(vld1q_u8(p.add(224)), vld1q_u8(p.add(240))),
            );
            vmaxvq_u8(vorrq_u8(vorrq_u8(a0, a1), vorrq_u8(a2, a3)))
        };
        if max >= 0x80 {
            return is_valid_utf8_simd_neon(&b[i..]);
        }
        i += 256;
    }

    while i + 64 <= n {
        // SAFETY: `i + 64 <= n`, so all four 16-byte loads are in bounds.
        let max = unsafe {
            let p = ptr.add(i);
            let v0 = vld1q_u8(p);
            let v1 = vld1q_u8(p.add(16));
            let v2 = vld1q_u8(p.add(32));
            let v3 = vld1q_u8(p.add(48));
            vmaxvq_u8(vorrq_u8(vorrq_u8(v0, v1), vorrq_u8(v2, v3)))
        };
        if max >= 0x80 {
            return is_valid_utf8_simd_neon(&b[i..]);
        }
        i += 64;
    }

    if i < n {
        // SAFETY: `n > 64`, so the trailing 64-byte overlapping window is in bounds.
        let max = unsafe {
            let p = ptr.add(n - 64);
            let v0 = vld1q_u8(p);
            let v1 = vld1q_u8(p.add(16));
            let v2 = vld1q_u8(p.add(32));
            let v3 = vld1q_u8(p.add(48));
            vmaxvq_u8(vorrq_u8(vorrq_u8(v0, v1), vorrq_u8(v2, v3)))
        };
        if max >= 0x80 {
            return is_valid_utf8_simd_neon(&b[i..]);
        }
    }
    true
}

/// Keiser-Lemire 16-byte NEON UTF-8 validator.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline(never)]
fn is_valid_utf8_simd_neon(b: &[u8]) -> bool {
    use core::arch::aarch64::{
        vandq_u8, vcgeq_u8, vdupq_n_u8, veorq_u8, vextq_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
        vqsubq_u8, vqtbl1q_u8, vshrq_n_u8,
    };

    let n = b.len();
    let ptr = b.as_ptr();

    // SAFETY: All static LUT arrays have length 16; loop loads are guarded by `i + 16 <= n`;
    // tail buffer has length 16 with zero padding.
    unsafe {
        let lut_b1_hi = vld1q_u8(UTF8_B1_HI_16.as_ptr());
        let lut_b1_lo = vld1q_u8(UTF8_B1_LO_16.as_ptr());
        let lut_b2_hi = vld1q_u8(UTF8_B2_HI_16.as_ptr());
        let v_incomplete = vld1q_u8(UTF8_INCOMPLETE_16.as_ptr());
        let v_0f = vdupq_n_u8(0x0F);
        let v_80 = vdupq_n_u8(0x80);
        let v_e0 = vdupq_n_u8(0xE0);
        let v_f0 = vdupq_n_u8(0xF0);
        let zero = vdupq_n_u8(0);

        let mut prev = zero;
        let mut prev_incomplete = zero;
        let mut err = zero;

        let mut i = 0usize;
        while i + 16 <= n {
            let cur = vld1q_u8(ptr.add(i));
            if vmaxvq_u8(cur) < 0x80 {
                err = vorrq_u8(err, prev_incomplete);
                prev = cur;
                prev_incomplete = zero;
                i += 16;
                continue;
            }
            let prev1 = vextq_u8::<15>(prev, cur);
            let prev2 = vextq_u8::<14>(prev, cur);
            let prev3 = vextq_u8::<13>(prev, cur);

            let sc = vandq_u8(
                vandq_u8(
                    vqtbl1q_u8(lut_b1_hi, vshrq_n_u8::<4>(prev1)),
                    vqtbl1q_u8(lut_b1_lo, vandq_u8(prev1, v_0f)),
                ),
                vqtbl1q_u8(lut_b2_hi, vshrq_n_u8::<4>(cur)),
            );
            let is34 = vandq_u8(vorrq_u8(vcgeq_u8(prev2, v_e0), vcgeq_u8(prev3, v_f0)), v_80);
            err = vorrq_u8(err, veorq_u8(sc, is34));

            prev = cur;
            prev_incomplete = vqsubq_u8(cur, v_incomplete);
            i += 16;
        }

        let rem = n - i;
        if rem > 0 {
            let mut tail = [0u8; 16];
            core::ptr::copy_nonoverlapping(ptr.add(i), tail.as_mut_ptr(), rem);
            let cur = vld1q_u8(tail.as_ptr());
            let prev1 = vextq_u8::<15>(prev, cur);
            let prev2 = vextq_u8::<14>(prev, cur);
            let prev3 = vextq_u8::<13>(prev, cur);

            let sc = vandq_u8(
                vandq_u8(
                    vqtbl1q_u8(lut_b1_hi, vshrq_n_u8::<4>(prev1)),
                    vqtbl1q_u8(lut_b1_lo, vandq_u8(prev1, v_0f)),
                ),
                vqtbl1q_u8(lut_b2_hi, vshrq_n_u8::<4>(cur)),
            );
            let is34 = vandq_u8(vorrq_u8(vcgeq_u8(prev2, v_e0), vcgeq_u8(prev3, v_f0)), v_80);
            err = vorrq_u8(err, veorq_u8(sc, is34));
        } else {
            err = vorrq_u8(err, prev_incomplete);
        }

        vmaxvq_u8(err) == 0
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn is_valid_utf8_long_x86_64(b: &[u8]) -> bool {
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: `is_x86_feature_detected!("avx2")` verified AVX2 support on this CPU.
        return unsafe { is_valid_utf8_long_avx2(b) };
    }
    if std::arch::is_x86_feature_detected!("ssse3") {
        // SAFETY: `is_x86_feature_detected!("ssse3")` verified SSSE3 support on this CPU.
        return unsafe { is_valid_utf8_long_ssse3(b) };
    }
    is_valid_utf8_long_sse2(b)
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn is_valid_utf8_non_ascii_x86_64(b: &[u8]) -> bool {
    if b.len() >= 32 && std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: `is_x86_feature_detected!("avx2")` verified AVX2 support on this CPU.
        return unsafe { is_valid_utf8_simd_avx2(b) };
    }
    if std::arch::is_x86_feature_detected!("ssse3") {
        // SAFETY: `is_x86_feature_detected!("ssse3")` verified SSSE3 support on this CPU.
        return unsafe { is_valid_utf8_simd_ssse3(b) };
    }
    is_valid_utf8_scalar(b)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn is_valid_utf8_long_avx2(b: &[u8]) -> bool {
    use core::arch::x86_64::{__m256i, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_or_si256};

    let n = b.len();
    let ptr = b.as_ptr();
    let mut i = 0usize;

    while i + 128 <= n {
        // SAFETY: `i + 128 <= n` and caller verified AVX2 support.
        let mask = unsafe {
            let p = ptr.add(i);
            let v0 = _mm256_loadu_si256(p.cast::<__m256i>());
            let v1 = _mm256_loadu_si256(p.add(32).cast::<__m256i>());
            let v2 = _mm256_loadu_si256(p.add(64).cast::<__m256i>());
            let v3 = _mm256_loadu_si256(p.add(96).cast::<__m256i>());
            _mm256_movemask_epi8(_mm256_or_si256(
                _mm256_or_si256(v0, v1),
                _mm256_or_si256(v2, v3),
            ))
        };
        if mask != 0 {
            // SAFETY: Caller verified AVX2 support.
            return unsafe { is_valid_utf8_simd_avx2(&b[i..]) };
        }
        i += 128;
    }

    while i + 32 <= n {
        // SAFETY: `i + 32 <= n` and caller verified AVX2 support.
        let mask = unsafe {
            let v = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
            _mm256_movemask_epi8(v)
        };
        if mask != 0 {
            // SAFETY: Caller verified AVX2 support.
            return unsafe { is_valid_utf8_simd_avx2(&b[i..]) };
        }
        i += 32;
    }

    if i < n {
        // SAFETY: `n > 32`, so `(n-32)..n` is in bounds and caller verified AVX2 support.
        let mask = unsafe {
            let v = _mm256_loadu_si256(ptr.add(n - 32).cast::<__m256i>());
            _mm256_movemask_epi8(v)
        };
        if mask != 0 {
            // SAFETY: Caller verified AVX2 support.
            return unsafe { is_valid_utf8_simd_avx2(&b[i..]) };
        }
    }
    true
}

/// Keiser-Lemire 32-byte AVX2 UTF-8 validator.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn is_valid_utf8_simd_avx2(b: &[u8]) -> bool {
    use core::arch::x86_64::{
        __m256i, _mm256_alignr_epi8, _mm256_and_si256, _mm256_cmpgt_epi8, _mm256_loadu_si256,
        _mm256_movemask_epi8, _mm256_or_si256, _mm256_permute2x128_si256, _mm256_set1_epi8,
        _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_srli_epi16, _mm256_subs_epu8,
        _mm256_testz_si256, _mm256_xor_si256,
    };

    let n = b.len();
    let ptr = b.as_ptr();

    // SAFETY: Caller verified AVX2 support; all LUT arrays have length 32; loop loads are
    // bounded by `i + 32 <= n`; tail buffer has length 32 with zero padding.
    unsafe {
        let lut_b1_hi = _mm256_loadu_si256(UTF8_B1_HI_32.as_ptr().cast::<__m256i>());
        let lut_b1_lo = _mm256_loadu_si256(UTF8_B1_LO_32.as_ptr().cast::<__m256i>());
        let lut_b2_hi = _mm256_loadu_si256(UTF8_B2_HI_32.as_ptr().cast::<__m256i>());
        let v_incomplete = _mm256_loadu_si256(UTF8_INCOMPLETE_32.as_ptr().cast::<__m256i>());
        let v_0f = _mm256_set1_epi8(0x0F);
        let v_80 = _mm256_set1_epi8(0x80u8 as i8);
        let v_df = _mm256_set1_epi8(0xDFu8 as i8);
        let v_ef = _mm256_set1_epi8(0xEFu8 as i8);
        let zero = _mm256_setzero_si256();

        let mut prev = zero;
        let mut prev_incomplete = zero;
        let mut err = zero;

        let mut i = 0usize;
        while i + 32 <= n {
            let cur = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
            if _mm256_movemask_epi8(cur) == 0 {
                err = _mm256_or_si256(err, prev_incomplete);
                prev = cur;
                prev_incomplete = zero;
                i += 32;
                continue;
            }
            let prev_hi_cur_lo = _mm256_permute2x128_si256::<0x21>(prev, cur);
            let prev1 = _mm256_alignr_epi8::<15>(cur, prev_hi_cur_lo);
            let prev2 = _mm256_alignr_epi8::<14>(cur, prev_hi_cur_lo);
            let prev3 = _mm256_alignr_epi8::<13>(cur, prev_hi_cur_lo);

            let p1_hi = _mm256_and_si256(_mm256_srli_epi16::<4>(prev1), v_0f);
            let p1_lo = _mm256_and_si256(prev1, v_0f);
            let c_hi = _mm256_and_si256(_mm256_srli_epi16::<4>(cur), v_0f);

            let sc = _mm256_and_si256(
                _mm256_and_si256(
                    _mm256_shuffle_epi8(lut_b1_hi, p1_hi),
                    _mm256_shuffle_epi8(lut_b1_lo, p1_lo),
                ),
                _mm256_shuffle_epi8(lut_b2_hi, c_hi),
            );
            let is34_raw =
                _mm256_or_si256(_mm256_subs_epu8(prev2, v_df), _mm256_subs_epu8(prev3, v_ef));
            let is34 = _mm256_and_si256(_mm256_cmpgt_epi8(is34_raw, zero), v_80);
            err = _mm256_or_si256(err, _mm256_xor_si256(sc, is34));

            prev = cur;
            prev_incomplete = _mm256_subs_epu8(cur, v_incomplete);
            i += 32;
        }

        let rem = n - i;
        if rem > 0 {
            let mut tail = [0u8; 32];
            core::ptr::copy_nonoverlapping(ptr.add(i), tail.as_mut_ptr(), rem);
            let cur = _mm256_loadu_si256(tail.as_ptr().cast::<__m256i>());
            let prev_hi_cur_lo = _mm256_permute2x128_si256::<0x21>(prev, cur);
            let prev1 = _mm256_alignr_epi8::<15>(cur, prev_hi_cur_lo);
            let prev2 = _mm256_alignr_epi8::<14>(cur, prev_hi_cur_lo);
            let prev3 = _mm256_alignr_epi8::<13>(cur, prev_hi_cur_lo);

            let p1_hi = _mm256_and_si256(_mm256_srli_epi16::<4>(prev1), v_0f);
            let p1_lo = _mm256_and_si256(prev1, v_0f);
            let c_hi = _mm256_and_si256(_mm256_srli_epi16::<4>(cur), v_0f);

            let sc = _mm256_and_si256(
                _mm256_and_si256(
                    _mm256_shuffle_epi8(lut_b1_hi, p1_hi),
                    _mm256_shuffle_epi8(lut_b1_lo, p1_lo),
                ),
                _mm256_shuffle_epi8(lut_b2_hi, c_hi),
            );
            let is34_raw =
                _mm256_or_si256(_mm256_subs_epu8(prev2, v_df), _mm256_subs_epu8(prev3, v_ef));
            let is34 = _mm256_and_si256(_mm256_cmpgt_epi8(is34_raw, zero), v_80);
            err = _mm256_or_si256(err, _mm256_xor_si256(sc, is34));
        } else {
            err = _mm256_or_si256(err, prev_incomplete);
        }

        _mm256_testz_si256(err, err) != 0
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn is_valid_utf8_long_ssse3(b: &[u8]) -> bool {
    use core::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128};

    let n = b.len();
    let ptr = b.as_ptr();
    let mut i = 0usize;

    while i + 64 <= n {
        // SAFETY: `i + 64 <= n` and SSE2 is baseline on x86_64.
        let mask = unsafe {
            let p = ptr.add(i);
            let v0 = _mm_loadu_si128(p.cast::<__m128i>());
            let v1 = _mm_loadu_si128(p.add(16).cast::<__m128i>());
            let v2 = _mm_loadu_si128(p.add(32).cast::<__m128i>());
            let v3 = _mm_loadu_si128(p.add(48).cast::<__m128i>());
            _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(v0, v1), _mm_or_si128(v2, v3)))
        };
        if mask != 0 {
            // SAFETY: Caller verified SSSE3 support.
            return unsafe { is_valid_utf8_simd_ssse3(&b[i..]) };
        }
        i += 64;
    }

    while i + 16 <= n {
        // SAFETY: `i + 16 <= n` and SSE2 is baseline on x86_64.
        let mask = unsafe { _mm_movemask_epi8(_mm_loadu_si128(ptr.add(i).cast::<__m128i>())) };
        if mask != 0 {
            // SAFETY: Caller verified SSSE3 support.
            return unsafe { is_valid_utf8_simd_ssse3(&b[i..]) };
        }
        i += 16;
    }

    if i < n {
        // SAFETY: `n > 32`, so `(n-16)..n` is in bounds.
        let mask = unsafe { _mm_movemask_epi8(_mm_loadu_si128(ptr.add(n - 16).cast::<__m128i>())) };
        if mask != 0 {
            // SAFETY: Caller verified SSSE3 support.
            return unsafe { is_valid_utf8_simd_ssse3(&b[i..]) };
        }
    }
    true
}

/// Keiser-Lemire 16-byte SSSE3 UTF-8 validator.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn is_valid_utf8_simd_ssse3(b: &[u8]) -> bool {
    use core::arch::x86_64::{
        __m128i, _mm_alignr_epi8, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_loadu_si128,
        _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_setzero_si128, _mm_shuffle_epi8,
        _mm_srli_epi16, _mm_subs_epu8, _mm_xor_si128,
    };

    let n = b.len();
    let ptr = b.as_ptr();

    // SAFETY: Caller verified SSSE3 support; all LUT arrays have length 16; loop loads are
    // bounded by `i + 16 <= n`; tail buffer has length 16 with zero padding.
    unsafe {
        let lut_b1_hi = _mm_loadu_si128(UTF8_B1_HI_16.as_ptr().cast::<__m128i>());
        let lut_b1_lo = _mm_loadu_si128(UTF8_B1_LO_16.as_ptr().cast::<__m128i>());
        let lut_b2_hi = _mm_loadu_si128(UTF8_B2_HI_16.as_ptr().cast::<__m128i>());
        let v_incomplete = _mm_loadu_si128(UTF8_INCOMPLETE_16.as_ptr().cast::<__m128i>());
        let v_0f = _mm_set1_epi8(0x0F);
        let v_80 = _mm_set1_epi8(0x80u8 as i8);
        let v_df = _mm_set1_epi8(0xDFu8 as i8);
        let v_ef = _mm_set1_epi8(0xEFu8 as i8);
        let zero = _mm_setzero_si128();

        let mut prev = zero;
        let mut prev_incomplete = zero;
        let mut err = zero;

        let mut i = 0usize;
        while i + 16 <= n {
            let cur = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
            if _mm_movemask_epi8(cur) == 0 {
                err = _mm_or_si128(err, prev_incomplete);
                prev = cur;
                prev_incomplete = zero;
                i += 16;
                continue;
            }
            let prev1 = _mm_alignr_epi8::<15>(cur, prev);
            let prev2 = _mm_alignr_epi8::<14>(cur, prev);
            let prev3 = _mm_alignr_epi8::<13>(cur, prev);

            let p1_hi = _mm_and_si128(_mm_srli_epi16::<4>(prev1), v_0f);
            let p1_lo = _mm_and_si128(prev1, v_0f);
            let c_hi = _mm_and_si128(_mm_srli_epi16::<4>(cur), v_0f);

            let sc = _mm_and_si128(
                _mm_and_si128(
                    _mm_shuffle_epi8(lut_b1_hi, p1_hi),
                    _mm_shuffle_epi8(lut_b1_lo, p1_lo),
                ),
                _mm_shuffle_epi8(lut_b2_hi, c_hi),
            );
            let is34_raw = _mm_or_si128(_mm_subs_epu8(prev2, v_df), _mm_subs_epu8(prev3, v_ef));
            let is34 = _mm_and_si128(_mm_cmpgt_epi8(is34_raw, zero), v_80);
            err = _mm_or_si128(err, _mm_xor_si128(sc, is34));

            prev = cur;
            prev_incomplete = _mm_subs_epu8(cur, v_incomplete);
            i += 16;
        }

        let rem = n - i;
        if rem > 0 {
            let mut tail = [0u8; 16];
            core::ptr::copy_nonoverlapping(ptr.add(i), tail.as_mut_ptr(), rem);
            let cur = _mm_loadu_si128(tail.as_ptr().cast::<__m128i>());
            let prev1 = _mm_alignr_epi8::<15>(cur, prev);
            let prev2 = _mm_alignr_epi8::<14>(cur, prev);
            let prev3 = _mm_alignr_epi8::<13>(cur, prev);

            let p1_hi = _mm_and_si128(_mm_srli_epi16::<4>(prev1), v_0f);
            let p1_lo = _mm_and_si128(prev1, v_0f);
            let c_hi = _mm_and_si128(_mm_srli_epi16::<4>(cur), v_0f);

            let sc = _mm_and_si128(
                _mm_and_si128(
                    _mm_shuffle_epi8(lut_b1_hi, p1_hi),
                    _mm_shuffle_epi8(lut_b1_lo, p1_lo),
                ),
                _mm_shuffle_epi8(lut_b2_hi, c_hi),
            );
            let is34_raw = _mm_or_si128(_mm_subs_epu8(prev2, v_df), _mm_subs_epu8(prev3, v_ef));
            let is34 = _mm_and_si128(_mm_cmpgt_epi8(is34_raw, zero), v_80);
            err = _mm_or_si128(err, _mm_xor_si128(sc, is34));
        } else {
            err = _mm_or_si128(err, prev_incomplete);
        }

        _mm_movemask_epi8(_mm_cmpeq_epi8(err, zero)) == 0xFFFF
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn is_valid_utf8_long_sse2(b: &[u8]) -> bool {
    use core::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128};

    let n = b.len();
    let ptr = b.as_ptr();
    let mut i = 0usize;

    while i + 64 <= n {
        // SAFETY: `i + 64 <= n` and SSE2 is baseline on x86_64.
        let mask = unsafe {
            let p = ptr.add(i);
            let v0 = _mm_loadu_si128(p.cast::<__m128i>());
            let v1 = _mm_loadu_si128(p.add(16).cast::<__m128i>());
            let v2 = _mm_loadu_si128(p.add(32).cast::<__m128i>());
            let v3 = _mm_loadu_si128(p.add(48).cast::<__m128i>());
            _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(v0, v1), _mm_or_si128(v2, v3)))
        };
        if mask != 0 {
            return is_valid_utf8_scalar(&b[i..]);
        }
        i += 64;
    }

    while i + 16 <= n {
        // SAFETY: `i + 16 <= n` and SSE2 is baseline on x86_64.
        let mask = unsafe { _mm_movemask_epi8(_mm_loadu_si128(ptr.add(i).cast::<__m128i>())) };
        if mask != 0 {
            return is_valid_utf8_scalar(&b[i..]);
        }
        i += 16;
    }

    if i < n {
        // SAFETY: `n > 32`, so `(n-16)..n` is in bounds.
        let mask = unsafe { _mm_movemask_epi8(_mm_loadu_si128(ptr.add(n - 16).cast::<__m128i>())) };
        if mask != 0 {
            return is_valid_utf8_scalar(&b[i..]);
        }
    }
    true
}

#[cfg(not(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    target_arch = "x86_64"
)))]
#[inline(never)]
fn is_valid_utf8_long_swar(b: &[u8]) -> bool {
    let n = b.len();
    let mut i = 0usize;
    while i + 32 <= n {
        let w0 = u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        let w1 = u64::from_le_bytes(b[i + 8..i + 16].try_into().unwrap());
        let w2 = u64::from_le_bytes(b[i + 16..i + 24].try_into().unwrap());
        let w3 = u64::from_le_bytes(b[i + 24..i + 32].try_into().unwrap());
        if ((w0 | w1 | w2 | w3) & 0x8080_8080_8080_8080) != 0 {
            return is_valid_utf8_scalar(&b[i..]);
        }
        i += 32;
    }
    if i < n {
        let t0 = u64::from_le_bytes(b[n - 32..n - 24].try_into().unwrap());
        let t1 = u64::from_le_bytes(b[n - 24..n - 16].try_into().unwrap());
        let t2 = u64::from_le_bytes(b[n - 16..n - 8].try_into().unwrap());
        let t3 = u64::from_le_bytes(b[n - 8..n].try_into().unwrap());
        if ((t0 | t1 | t2 | t3) & 0x8080_8080_8080_8080) != 0 {
            return is_valid_utf8_scalar(&b[i..]);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_matches_std(b: &[u8]) {
        let want = core::str::from_utf8(b).is_ok();
        let got = is_valid_utf8(b);
        assert_eq!(got, want, "is_valid_utf8 mismatch on {:02x?}", b);
    }

    #[test]
    fn exhaustive_lengths_and_high_bytes() {
        assert_matches_std(&[]);
        let suffixes: &[&[u8]] = &[
            "é".as_bytes(),
            "世界".as_bytes(),
            "🚀".as_bytes(),
            b"\xC0\x80",
            b"\xED\xA0\x80",
            b"\xED\xBF\xBF",
            b"\xF0\x80\x80\x80",
            b"\xF4\x90\x80\x80",
            b"\xE2\x82",
            b"\xF0\x9F\x9A",
        ];
        for n in 0..=272 {
            let mut buf = vec![b'a'; n];
            assert_matches_std(&buf);
            if n <= 144 {
                for i in 0..n {
                    for c in 0x80u8..=0xFF {
                        buf[i] = c;
                        assert_matches_std(&buf);
                    }
                    buf[i] = b'a';
                }
            }
            for suf in suffixes {
                let mut a = buf.clone();
                a.extend_from_slice(suf);
                assert_matches_std(&a);

                let mut p = Vec::with_capacity(suf.len() + n);
                p.extend_from_slice(suf);
                p.extend_from_slice(&buf);
                assert_matches_std(&p);
            }
        }
    }

    #[test]
    fn chunk_boundary_multibyte_and_truncated_sequences() {
        let seqs: &[&[u8]] = &[
            "é".as_bytes(),
            "世界".as_bytes(),
            "🚀".as_bytes(),
            b"\xC3",
            b"\xE4\xB8",
            b"\xF0\x9F\x9A",
            b"\xED\xA0\x80",
            b"\xF4\x90\x80\x80",
            b"\xC0\x80",
            b"\xF0\x80\x80\x80",
            b"\xE0\x80\x80",
            b"\xF5\x80\x80\x80",
        ];
        for &boundary in &[16usize, 32, 64, 128, 256] {
            for &seq in seqs {
                for shift in -4isize..=4 {
                    let Some(pos) = boundary.checked_add_signed(shift) else {
                        continue;
                    };
                    let mut buf = vec![b'a'; pos];
                    buf.extend_from_slice(seq);
                    assert_matches_std(&buf);
                    buf.extend(core::iter::repeat_n(b'b', 64));
                    assert_matches_std(&buf);
                }
            }
        }
    }

    #[test]
    fn pseudo_random_slices_match_std() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2000 {
            let len = (next_u64() % 2048) as usize;
            let mut buf = vec![0u8; len];
            for slot in &mut buf {
                *slot = (next_u64() & 0xFF) as u8;
            }
            assert_matches_std(&buf);
        }
    }

    #[test]
    fn long_valid_utf8_corpora() {
        for unit in [
            "abcdefgh12345678",
            "hello-世界-café-🚀-",
            "日本語テキスト検証用文字列",
            "🚀🔥⚡🧪📦",
        ] {
            let repeated = unit.repeat(256);
            assert!(is_valid_utf8(repeated.as_bytes()));
            let mut corrupted = repeated.into_bytes();
            let mid = corrupted.len() / 2;
            corrupted[mid] = 0xFF;
            assert!(!is_valid_utf8(&corrupted));
        }
    }
}
