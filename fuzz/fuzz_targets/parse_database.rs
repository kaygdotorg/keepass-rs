#![no_main]

use keepass::{Database, DatabaseKey, OpenLimits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = OpenLimits {
        max_argon2_memory: 1024 * 1024,     // 1 MiB
        max_argon2_iterations: 2,
        max_argon2_parallelism: 2,
        max_aes_kdf_rounds: 1_000,
        max_decompressed_bytes: 1024 * 1024, // 1 MiB
    };
    let key = DatabaseKey::new().with_password("demopass");
    let _ = Database::parse_with_limits(data, key, limits);
});
