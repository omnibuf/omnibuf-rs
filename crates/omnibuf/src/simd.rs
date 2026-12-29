//! SIMD bulk array helpers for ASCII scanning, strict boolean byte validation,
//! and 1-byte Prefix-Varint array validation/decoding (`aarch64` NEON, `x86_64` AVX2/SSE2,
//! with portable 64-bit SWAR fallback).

/// Reports whether every byte in `b` is 7-bit ASCII (`< 0x80`).
#[inline]
pub(crate) fn is_ascii_simd(b: &[u8]) -> bool {
    let n = b.len();
    let ptr = b.as_ptr();
    if n <= 16 {
        if n >= 8 {
            // SAFETY: `n >= 8`, so `0..8` and `(n-8)..n` are in bounds.
            let (lo, hi) = unsafe {
                (
                    core::ptr::read_unaligned(ptr.cast::<u64>()),
                    core::ptr::read_unaligned(ptr.add(n - 8).cast::<u64>()),
                )
            };
            return ((lo | hi) & 0x8080_8080_8080_8080) == 0;
        }
        if n >= 4 {
            // SAFETY: `n >= 4`, so `0..4` and `(n-4)..n` are in bounds.
            let (lo, hi) = unsafe {
                (
                    core::ptr::read_unaligned(ptr.cast::<u32>()),
                    core::ptr::read_unaligned(ptr.add(n - 4).cast::<u32>()),
                )
            };
            return ((lo | hi) & 0x8080_8080) == 0;
        }
        if n > 0 {
            // SAFETY: `1 <= n <= 3`.
            return unsafe { (*ptr | *ptr.add(n >> 1) | *ptr.add(n - 1)) < 0x80 };
        }
        return true;
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vld1q_u8, vmaxvq_u8, vorrq_u8};
        if n <= 32 {
            // SAFETY: `17 <= n <= 32`, so `0..16` and `(n-16)..n` are in bounds.
            return unsafe {
                let v0 = vld1q_u8(ptr);
                let v1 = vld1q_u8(ptr.add(n - 16));
                vmaxvq_u8(vorrq_u8(v0, v1)) < 0x80
            };
        }
        if n <= 64 {
            // SAFETY: `33 <= n <= 64`, so all four 16-byte loads are in bounds.
            return unsafe {
                let v0 = vld1q_u8(ptr);
                let v1 = vld1q_u8(ptr.add(16));
                let v2 = vld1q_u8(ptr.add(n - 32));
                let v3 = vld1q_u8(ptr.add(n - 16));
                vmaxvq_u8(vorrq_u8(vorrq_u8(v0, v1), vorrq_u8(v2, v3))) < 0x80
            };
        }
        is_ascii_neon(b)
    }

    #[cfg(target_arch = "x86_64")]
    {
        is_ascii_x86_64(b)
    }

    #[cfg(not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        target_arch = "x86_64"
    )))]
    {
        is_ascii_swar(b)
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline(never)]
fn is_ascii_neon(b: &[u8]) -> bool {
    use core::arch::aarch64::{vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};
    let n = b.len();
    let ptr = b.as_ptr();
    let mut i = 0usize;
    while i + 256 <= n {
        // SAFETY: `i + 256 <= n`, so all 16 loads are in bounds.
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
            return false;
        }
        i += 256;
    }
    // SAFETY: Remaining loops stay within `0..n`, and `n > 16` for trailing 16-byte load.
    unsafe {
        let mut acc = vdupq_n_u8(0);
        while i + 64 <= n {
            let p = ptr.add(i);
            let v01 = vorrq_u8(vld1q_u8(p), vld1q_u8(p.add(16)));
            let v23 = vorrq_u8(vld1q_u8(p.add(32)), vld1q_u8(p.add(48)));
            acc = vorrq_u8(acc, vorrq_u8(v01, v23));
            i += 64;
        }
        while i + 16 <= n {
            acc = vorrq_u8(acc, vld1q_u8(ptr.add(i)));
            i += 16;
        }
        if i < n {
            acc = vorrq_u8(acc, vld1q_u8(ptr.add(n - 16)));
        }
        vmaxvq_u8(acc) < 0x80
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn is_ascii_x86_64(b: &[u8]) -> bool {
    if b.len() >= 32 && std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: `is_x86_feature_detected!("avx2")` verified AVX2 support.
        return unsafe { is_ascii_avx2(b) };
    }
    use core::arch::x86_64::{
        __m128i, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_setzero_si128,
    };
    let n = b.len();
    let ptr = b.as_ptr();
    let mut i = 0usize;
    // SAFETY: SSE2 is baseline on x86_64, `n > 16`, and all loads stay in bounds.
    unsafe {
        let mut acc = _mm_setzero_si128();
        while i + 64 <= n {
            let p = ptr.add(i);
            let v0 = _mm_loadu_si128(p.cast::<__m128i>());
            let v1 = _mm_loadu_si128(p.add(16).cast::<__m128i>());
            let v2 = _mm_loadu_si128(p.add(32).cast::<__m128i>());
            let v3 = _mm_loadu_si128(p.add(48).cast::<__m128i>());
            acc = _mm_or_si128(
                acc,
                _mm_or_si128(_mm_or_si128(v0, v1), _mm_or_si128(v2, v3)),
            );
            i += 64;
        }
        while i + 16 <= n {
            acc = _mm_or_si128(acc, _mm_loadu_si128(ptr.add(i).cast::<__m128i>()));
            i += 16;
        }
        if i < n {
            acc = _mm_or_si128(acc, _mm_loadu_si128(ptr.add(n - 16).cast::<__m128i>()));
        }
        _mm_movemask_epi8(acc) == 0
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn is_ascii_avx2(b: &[u8]) -> bool {
    use core::arch::x86_64::{
        __m256i, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_or_si256, _mm256_setzero_si256,
    };
    let n = b.len();
    let ptr = b.as_ptr();
    let mut i = 0usize;
    // SAFETY: Caller verified AVX2 support, `n >= 32`, and all loads stay in bounds.
    unsafe {
        while i + 128 <= n {
            let p = ptr.add(i);
            let v0 = _mm256_loadu_si256(p.cast::<__m256i>());
            let v1 = _mm256_loadu_si256(p.add(32).cast::<__m256i>());
            let v2 = _mm256_loadu_si256(p.add(64).cast::<__m256i>());
            let v3 = _mm256_loadu_si256(p.add(96).cast::<__m256i>());
            if _mm256_movemask_epi8(_mm256_or_si256(
                _mm256_or_si256(v0, v1),
                _mm256_or_si256(v2, v3),
            )) != 0
            {
                return false;
            }
            i += 128;
        }
        let mut acc = _mm256_setzero_si256();
        while i + 32 <= n {
            acc = _mm256_or_si256(acc, _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()));
            i += 32;
        }
        if i < n {
            acc = _mm256_or_si256(acc, _mm256_loadu_si256(ptr.add(n - 32).cast::<__m256i>()));
        }
        _mm256_movemask_epi8(acc) == 0
    }
}

#[cfg(not(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    target_arch = "x86_64"
)))]
fn is_ascii_swar(b: &[u8]) -> bool {
    let n = b.len();
    let ptr = b.as_ptr();
    let mut i = 0usize;
    while i + 8 <= n {
        // SAFETY: `i + 8 <= n`.
        let w = unsafe { core::ptr::read_unaligned(ptr.add(i).cast::<u64>()) };
        if (w & 0x8080_8080_8080_8080) != 0 {
            return false;
        }
        i += 8;
    }
    if i < n && n >= 8 {
        // SAFETY: `n >= 8`.
        let w = unsafe { core::ptr::read_unaligned(ptr.add(n - 8).cast::<u64>()) };
        return (w & 0x8080_8080_8080_8080) == 0;
    }
    true
}

/// Reports whether every byte in `bytes` is a strict boolean wire byte (`0x00` or `0x01`).
#[inline]
pub(crate) fn all_valid_bool_bytes(bytes: &[u8]) -> bool {
    let n = bytes.len();
    let ptr = bytes.as_ptr();
    if n < 16 {
        return all_valid_bool_bytes_short(ptr, n);
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        all_valid_bool_bytes_neon(ptr, n)
    }

    #[cfg(target_arch = "x86_64")]
    {
        all_valid_bool_bytes_x86_64(bytes)
    }

    #[cfg(not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        target_arch = "x86_64"
    )))]
    {
        all_valid_bool_bytes_swar(ptr, n)
    }
}

#[inline(always)]
fn all_valid_bool_bytes_short(ptr: *const u8, n: usize) -> bool {
    if n >= 8 {
        // SAFETY: `n >= 8`, so `0..8` and `(n-8)..n` are in bounds.
        let (lo, hi) = unsafe {
            (
                core::ptr::read_unaligned(ptr.cast::<u64>()),
                core::ptr::read_unaligned(ptr.add(n - 8).cast::<u64>()),
            )
        };
        return ((lo | hi) & !0x0101_0101_0101_0101u64) == 0;
    }
    if n >= 4 {
        // SAFETY: `n >= 4`, so `0..4` and `(n-4)..n` are in bounds.
        let (lo, hi) = unsafe {
            (
                core::ptr::read_unaligned(ptr.cast::<u32>()),
                core::ptr::read_unaligned(ptr.add(n - 4).cast::<u32>()),
            )
        };
        return ((lo | hi) & !0x0101_0101u32) == 0;
    }
    if n > 0 {
        // SAFETY: `1 <= n <= 3`.
        return unsafe { (*ptr | *ptr.add(n >> 1) | *ptr.add(n - 1)) <= 1 };
    }
    true
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline(never)]
fn all_valid_bool_bytes_neon(ptr: *const u8, n: usize) -> bool {
    use core::arch::aarch64::{vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};
    let mut i = 0usize;
    // SAFETY: Caller guarantees `ptr` is valid for `n >= 16` bytes.
    unsafe {
        while i + 256 <= n {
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
            if vmaxvq_u8(vorrq_u8(vorrq_u8(a0, a1), vorrq_u8(a2, a3))) > 1 {
                return false;
            }
            i += 256;
        }
        let mut acc = vdupq_n_u8(0);
        while i + 64 <= n {
            let p = ptr.add(i);
            let v01 = vorrq_u8(vld1q_u8(p), vld1q_u8(p.add(16)));
            let v23 = vorrq_u8(vld1q_u8(p.add(32)), vld1q_u8(p.add(48)));
            acc = vorrq_u8(acc, vorrq_u8(v01, v23));
            i += 64;
        }
        while i + 16 <= n {
            acc = vorrq_u8(acc, vld1q_u8(ptr.add(i)));
            i += 16;
        }
        if i < n {
            acc = vorrq_u8(acc, vld1q_u8(ptr.add(n - 16)));
        }
        vmaxvq_u8(acc) <= 1
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn all_valid_bool_bytes_x86_64(bytes: &[u8]) -> bool {
    if bytes.len() >= 32 && std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: `is_x86_feature_detected!("avx2")` verified AVX2 support.
        return unsafe { all_valid_bool_bytes_avx2(bytes) };
    }
    use core::arch::x86_64::{
        __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
        _mm_set1_epi8, _mm_setzero_si128,
    };
    let n = bytes.len();
    let ptr = bytes.as_ptr();
    let mut i = 0usize;
    // SAFETY: SSE2 is baseline on x86_64, `n >= 16`, and all loads stay in bounds.
    unsafe {
        let mut acc = _mm_setzero_si128();
        while i + 64 <= n {
            let p = ptr.add(i);
            let v0 = _mm_loadu_si128(p.cast::<__m128i>());
            let v1 = _mm_loadu_si128(p.add(16).cast::<__m128i>());
            let v2 = _mm_loadu_si128(p.add(32).cast::<__m128i>());
            let v3 = _mm_loadu_si128(p.add(48).cast::<__m128i>());
            acc = _mm_or_si128(
                acc,
                _mm_or_si128(_mm_or_si128(v0, v1), _mm_or_si128(v2, v3)),
            );
            i += 64;
        }
        while i + 16 <= n {
            acc = _mm_or_si128(acc, _mm_loadu_si128(ptr.add(i).cast::<__m128i>()));
            i += 16;
        }
        if i < n {
            acc = _mm_or_si128(acc, _mm_loadu_si128(ptr.add(n - 16).cast::<__m128i>()));
        }
        let bad = _mm_and_si128(acc, _mm_set1_epi8(0xFEu8 as i8));
        _mm_movemask_epi8(_mm_cmpeq_epi8(bad, _mm_setzero_si128())) == 0xFFFF
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn all_valid_bool_bytes_avx2(bytes: &[u8]) -> bool {
    use core::arch::x86_64::{
        __m256i, _mm256_loadu_si256, _mm256_or_si256, _mm256_set1_epi8, _mm256_setzero_si256,
        _mm256_testz_si256,
    };
    let n = bytes.len();
    let ptr = bytes.as_ptr();
    let mut i = 0usize;
    // SAFETY: Caller verified AVX2 support, `n >= 32`, and all loads stay in bounds.
    unsafe {
        let mask_fe = _mm256_set1_epi8(0xFEu8 as i8);
        while i + 128 <= n {
            let p = ptr.add(i);
            let v0 = _mm256_loadu_si256(p.cast::<__m256i>());
            let v1 = _mm256_loadu_si256(p.add(32).cast::<__m256i>());
            let v2 = _mm256_loadu_si256(p.add(64).cast::<__m256i>());
            let v3 = _mm256_loadu_si256(p.add(96).cast::<__m256i>());
            let ored = _mm256_or_si256(_mm256_or_si256(v0, v1), _mm256_or_si256(v2, v3));
            if _mm256_testz_si256(ored, mask_fe) == 0 {
                return false;
            }
            i += 128;
        }
        let mut acc = _mm256_setzero_si256();
        while i + 32 <= n {
            acc = _mm256_or_si256(acc, _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()));
            i += 32;
        }
        if i < n {
            acc = _mm256_or_si256(acc, _mm256_loadu_si256(ptr.add(n - 32).cast::<__m256i>()));
        }
        _mm256_testz_si256(acc, mask_fe) != 0
    }
}

#[cfg(not(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    target_arch = "x86_64"
)))]
fn all_valid_bool_bytes_swar(ptr: *const u8, n: usize) -> bool {
    let mut i = 0usize;
    while i + 8 <= n {
        // SAFETY: `i + 8 <= n`.
        let w = unsafe { core::ptr::read_unaligned(ptr.add(i).cast::<u64>()) };
        if (w & !0x0101_0101_0101_0101u64) != 0 {
            return false;
        }
        i += 8;
    }
    if i < n {
        // SAFETY: `n >= 16`, so `(n-8)..n` is in bounds.
        let w = unsafe { core::ptr::read_unaligned(ptr.add(n - 8).cast::<u64>()) };
        return (w & !0x0101_0101_0101_0101u64) == 0;
    }
    true
}

/// Counts leading 1-byte Prefix-Varint elements (`(b & 1) == 1`) in `b`, up to `count`.
#[inline]
pub(crate) fn validate_1b_varints_prefix(b: &[u8], count: usize) -> usize {
    let limit = b.len().min(count);
    if limit < 8 {
        return 0;
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        if limit >= 16 {
            return validate_1b_varints_neon(b.as_ptr(), limit);
        }
        validate_1b_varints_swar(b.as_ptr(), limit)
    }

    #[cfg(target_arch = "x86_64")]
    {
        if limit >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: `is_x86_feature_detected!("avx2")` verified AVX2 support; `limit <= b.len()`.
            return unsafe { validate_1b_varints_avx2(b.as_ptr(), limit) };
        }
        if limit >= 16 {
            return validate_1b_varints_sse2(b.as_ptr(), limit);
        }
        validate_1b_varints_swar(b.as_ptr(), limit)
    }

    #[cfg(not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        target_arch = "x86_64"
    )))]
    {
        validate_1b_varints_swar(b.as_ptr(), limit)
    }
}

#[inline(always)]
fn validate_1b_varints_swar(ptr: *const u8, limit: usize) -> usize {
    let mut i = 0usize;
    while i + 8 <= limit {
        // SAFETY: `i + 8 <= limit <= slice.len()`.
        let w = unsafe { core::ptr::read_unaligned(ptr.add(i).cast::<u64>()) };
        if (w & 0x0101_0101_0101_0101) != 0x0101_0101_0101_0101 {
            break;
        }
        i += 8;
    }
    i
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline(never)]
fn validate_1b_varints_neon(ptr: *const u8, limit: usize) -> usize {
    use core::arch::aarch64::{vandq_u8, vdupq_n_u8, vld1q_u8, vminvq_u8};
    let mut i = 0usize;
    // SAFETY: Caller guarantees `ptr` is valid for `limit` bytes.
    unsafe {
        let v01 = vdupq_n_u8(1);
        while i + 64 <= limit {
            let p = ptr.add(i);
            let a = vandq_u8(
                vandq_u8(vld1q_u8(p), vld1q_u8(p.add(16))),
                vandq_u8(vld1q_u8(p.add(32)), vld1q_u8(p.add(48))),
            );
            if vminvq_u8(vandq_u8(a, v01)) == 0 {
                break;
            }
            i += 64;
        }
        while i + 16 <= limit {
            if vminvq_u8(vandq_u8(vld1q_u8(ptr.add(i)), v01)) == 0 {
                break;
            }
            i += 16;
        }
    }
    i + validate_1b_varints_swar(
        // SAFETY: `i <= limit`.
        unsafe { ptr.add(i) },
        limit - i,
    )
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn validate_1b_varints_avx2(ptr: *const u8, limit: usize) -> usize {
    use core::arch::x86_64::{
        __m256i, _mm256_and_si256, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_slli_epi16,
    };
    let mut i = 0usize;
    // SAFETY: Caller verified AVX2 support and `ptr` is valid for `limit` bytes.
    unsafe {
        while i + 128 <= limit {
            let p = ptr.add(i);
            let a = _mm256_and_si256(
                _mm256_and_si256(
                    _mm256_loadu_si256(p.cast::<__m256i>()),
                    _mm256_loadu_si256(p.add(32).cast::<__m256i>()),
                ),
                _mm256_and_si256(
                    _mm256_loadu_si256(p.add(64).cast::<__m256i>()),
                    _mm256_loadu_si256(p.add(96).cast::<__m256i>()),
                ),
            );
            if _mm256_movemask_epi8(_mm256_slli_epi16::<7>(a)) != -1 {
                break;
            }
            i += 128;
        }
        while i + 32 <= limit {
            let v = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
            if _mm256_movemask_epi8(_mm256_slli_epi16::<7>(v)) != -1 {
                break;
            }
            i += 32;
        }
    }
    i + validate_1b_varints_swar(
        // SAFETY: `i <= limit`.
        unsafe { ptr.add(i) },
        limit - i,
    )
}

#[cfg(target_arch = "x86_64")]
fn validate_1b_varints_sse2(ptr: *const u8, limit: usize) -> usize {
    use core::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_movemask_epi8, _mm_slli_epi16};
    let mut i = 0usize;
    // SAFETY: SSE2 is baseline on x86_64 and `ptr` is valid for `limit` bytes.
    unsafe {
        while i + 16 <= limit {
            let v = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
            if _mm_movemask_epi8(_mm_slli_epi16::<7>(v)) != 0xFFFF {
                break;
            }
            i += 16;
        }
    }
    i + validate_1b_varints_swar(
        // SAFETY: `i <= limit`.
        unsafe { ptr.add(i) },
        limit - i,
    )
}

/// Decodes leading 1-byte Prefix-Varint `u32` values directly into uninitialized `dst`.
///
/// # Safety
/// `dst` must be valid for writes of at least `max_elems` `u32` elements and must not overlap `src`.
#[inline]
pub(crate) unsafe fn decode_1b_varints_u32_raw(
    src: &[u8],
    dst: *mut u32,
    max_elems: usize,
) -> usize {
    let limit = src.len().min(max_elems);
    if limit < 8 {
        return 0;
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        if limit >= 16 {
            // SAFETY: Caller guarantees `dst` is writable for `limit` elements and disjoint from `src`.
            return unsafe { decode_1b_varints_u32_neon(src.as_ptr(), dst, limit) };
        }
        // SAFETY: Same as above.
        unsafe { decode_1b_varints_u32_swar(src.as_ptr(), dst, limit) }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if limit >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: `is_x86_feature_detected!("avx2")` verified AVX2 support and caller guarantees `dst`.
            return unsafe { decode_1b_varints_u32_avx2(src.as_ptr(), dst, limit) };
        }
        // SAFETY: Caller guarantees `dst` is writable for `limit` elements.
        unsafe { decode_1b_varints_u32_swar(src.as_ptr(), dst, limit) }
    }

    #[cfg(not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        target_arch = "x86_64"
    )))]
    {
        // SAFETY: Caller guarantees `dst` is writable for `limit` elements.
        unsafe { decode_1b_varints_u32_swar(src.as_ptr(), dst, limit) }
    }
}

#[inline(always)]
unsafe fn decode_1b_varints_u32_swar(src: *const u8, dst: *mut u32, limit: usize) -> usize {
    let mut i = 0usize;
    while i + 8 <= limit {
        // SAFETY: `i + 8 <= limit`; `src` and `dst` are valid and disjoint.
        unsafe {
            let w = core::ptr::read_unaligned(src.add(i).cast::<u64>());
            if (w & 0x0101_0101_0101_0101) != 0x0101_0101_0101_0101 {
                break;
            }
            dst.add(i).write(((w >> 1) & 0x7F) as u32);
            dst.add(i + 1).write(((w >> 9) & 0x7F) as u32);
            dst.add(i + 2).write(((w >> 17) & 0x7F) as u32);
            dst.add(i + 3).write(((w >> 25) & 0x7F) as u32);
            dst.add(i + 4).write(((w >> 33) & 0x7F) as u32);
            dst.add(i + 5).write(((w >> 41) & 0x7F) as u32);
            dst.add(i + 6).write(((w >> 49) & 0x7F) as u32);
            dst.add(i + 7).write(((w >> 57) & 0x7F) as u32);
        }
        i += 8;
    }
    i
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline(never)]
unsafe fn decode_1b_varints_u32_neon(src: *const u8, dst: *mut u32, limit: usize) -> usize {
    use core::arch::aarch64::{
        vandq_u8, vdupq_n_u8, vget_high_u8, vget_high_u16, vget_low_u8, vget_low_u16, vld1q_u8,
        vminvq_u8, vmovl_u8, vmovl_u16, vshrq_n_u8, vst1q_u32,
    };
    let mut i = 0usize;
    // SAFETY: Caller guarantees `src` is readable and `dst` is writable for `limit` elements.
    unsafe {
        let v01 = vdupq_n_u8(1);
        while i + 16 <= limit {
            let v = vld1q_u8(src.add(i));
            if vminvq_u8(vandq_u8(v, v01)) == 0 {
                break;
            }
            let u = vshrq_n_u8::<1>(v);
            let lo16 = vmovl_u8(vget_low_u8(u));
            let hi16 = vmovl_u8(vget_high_u8(u));
            vst1q_u32(dst.add(i), vmovl_u16(vget_low_u16(lo16)));
            vst1q_u32(dst.add(i + 4), vmovl_u16(vget_high_u16(lo16)));
            vst1q_u32(dst.add(i + 8), vmovl_u16(vget_low_u16(hi16)));
            vst1q_u32(dst.add(i + 12), vmovl_u16(vget_high_u16(hi16)));
            i += 16;
        }
        i + decode_1b_varints_u32_swar(src.add(i), dst.add(i), limit - i)
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn decode_1b_varints_u32_avx2(src: *const u8, dst: *mut u32, limit: usize) -> usize {
    use core::arch::x86_64::{
        __m256i, _mm_srli_si128, _mm256_and_si256, _mm256_castsi256_si128, _mm256_cvtepu8_epi32,
        _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8,
        _mm256_slli_epi16, _mm256_srli_epi16, _mm256_storeu_si256,
    };
    let mut i = 0usize;
    // SAFETY: Caller verified AVX2 support and guarantees `src`/`dst` bounds for `limit` elements.
    unsafe {
        let v7f = _mm256_set1_epi8(0x7F);
        while i + 32 <= limit {
            let v = _mm256_loadu_si256(src.add(i).cast::<__m256i>());
            if _mm256_movemask_epi8(_mm256_slli_epi16::<7>(v)) != -1 {
                break;
            }
            let u = _mm256_and_si256(_mm256_srli_epi16::<1>(v), v7f);
            let lo = _mm256_castsi256_si128(u);
            let hi = _mm256_extracti128_si256::<1>(u);
            _mm256_storeu_si256(dst.add(i).cast::<__m256i>(), _mm256_cvtepu8_epi32(lo));
            _mm256_storeu_si256(
                dst.add(i + 8).cast::<__m256i>(),
                _mm256_cvtepu8_epi32(_mm_srli_si128::<8>(lo)),
            );
            _mm256_storeu_si256(dst.add(i + 16).cast::<__m256i>(), _mm256_cvtepu8_epi32(hi));
            _mm256_storeu_si256(
                dst.add(i + 24).cast::<__m256i>(),
                _mm256_cvtepu8_epi32(_mm_srli_si128::<8>(hi)),
            );
            i += 32;
        }
        i + decode_1b_varints_u32_swar(src.add(i), dst.add(i), limit - i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_bool_bytes_matches_scalar() {
        for n in [
            0usize, 1, 3, 4, 7, 8, 15, 16, 17, 31, 32, 33, 64, 129, 256, 300,
        ] {
            let mut buf: Vec<u8> = (0..n).map(|i| (i & 1) as u8).collect();
            assert!(all_valid_bool_bytes(&buf), "n={n}");
            if n > 0 {
                for &idx in &[0, n / 2, n - 1] {
                    buf[idx] = 2;
                    assert!(!all_valid_bool_bytes(&buf), "n={n} idx={idx}");
                    buf[idx] = 0xFF;
                    assert!(!all_valid_bool_bytes(&buf), "n={n} idx={idx}");
                    buf[idx] = 1;
                }
            }
        }
    }

    #[test]
    fn simd_is_ascii_matches_scalar() {
        for n in [
            0usize, 1, 3, 4, 7, 8, 15, 16, 17, 31, 32, 33, 64, 129, 256, 300,
        ] {
            let mut buf = vec![b'a'; n];
            assert!(is_ascii_simd(&buf), "n={n}");
            if n > 0 {
                for &idx in &[0, n / 2, n - 1] {
                    buf[idx] = 0x80;
                    assert!(!is_ascii_simd(&buf), "n={n} idx={idx}");
                    buf[idx] = b'a';
                }
            }
        }
    }

    #[test]
    fn simd_1b_varints_validate_and_decode() {
        for n in [0usize, 1, 7, 8, 15, 16, 17, 31, 32, 33, 64, 129, 256] {
            let vals: Vec<u32> = (0..n).map(|i| (i % 128) as u32).collect();
            let enc: Vec<u8> = vals.iter().map(|&v| ((v as u8) << 1) | 1).collect();
            let skipped = validate_1b_varints_prefix(&enc, n);
            assert_eq!(skipped, (n / 8) * 8, "n={n}");

            let mut out = vec![0u32; n];
            // SAFETY: `out` has length `n` and does not overlap `enc`.
            let dec = unsafe { decode_1b_varints_u32_raw(&enc, out.as_mut_ptr(), n) };
            assert_eq!(dec, (n / 8) * 8, "n={n}");
            assert_eq!(&out[..dec], &vals[..dec], "n={n}");
        }
    }
}
