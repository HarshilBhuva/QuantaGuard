//! Reproducible classical-versus-PQC microbenchmarks.
//!
//! Timings are local implementation measurements, not protocol-level handshake
//! benchmarks. The report keeps each primitive operation separate and records
//! artifact sizes so results are not misrepresented as like-for-like totals.

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use p256::ecdh::diffie_hellman;
use p256::ecdsa::signature::{Signer as P256Signer, Verifier as P256Verifier};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use rand::rngs::OsRng;
use rsa::oaep::Oaep;
use rsa::pss::{SigningKey as RsaPssSigningKey, VerifyingKey as RsaPssVerifyingKey};
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::Serialize;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MESSAGE: &[u8] = b"QuantaGuard PQC benchmark message - fixed input for repeatability";
const RSA_BITS: usize = 2048;

#[derive(Debug, Parser)]
#[command(
    name = "pqc-bench",
    about = "Compare classical cryptographic operations with ML-KEM and ML-DSA"
)]
struct Args {
    /// Number of timed samples per operation.
    #[arg(long, default_value_t = 25)]
    iterations: usize,

    /// Number of untimed warm-up operations per benchmark.
    #[arg(long, default_value_t = 3)]
    warmup: usize,

    /// Optional JSON report output path. The summary table is always printed.
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkConfig {
    iterations: usize,
    warmup: usize,
}

#[derive(Debug, Serialize)]
struct SystemInfo {
    operating_system: &'static str,
    architecture: &'static str,
    logical_cpus: usize,
}

#[derive(Debug, Serialize)]
struct BenchmarkResult {
    family: String,
    algorithm: String,
    operation: String,
    iterations: usize,
    mean_ns: f64,
    median_ns: u64,
    p95_ns: u64,
    min_ns: u64,
    max_ns: u64,
    operations_per_second: f64,
}

#[derive(Debug, Serialize)]
struct BenchmarkReport {
    schema_version: u32,
    timestamp_unix_seconds: u64,
    system: SystemInfo,
    configuration: BenchmarkConfig,
    artifact_sizes_bytes: BTreeMap<String, usize>,
    results: Vec<BenchmarkResult>,
    interpretation: Vec<String>,
}

struct BenchmarkSuite {
    config: BenchmarkConfig,
}

impl BenchmarkSuite {
    fn new(config: BenchmarkConfig) -> Self {
        Self { config }
    }

    fn run(&self) -> Result<BenchmarkReport> {
        oqs::init();

        let mut results = Vec::new();
        let mut artifact_sizes_bytes = BTreeMap::new();

        // RSA-2048 key transport and RSA-PSS signatures.
        let rsa_private = RsaPrivateKey::new(&mut OsRng, RSA_BITS)
            .context("generating RSA-2048 benchmark keypair")?;
        let rsa_public = RsaPublicKey::from(&rsa_private);
        let rsa_ciphertext = rsa_public
            .encrypt(&mut OsRng, Oaep::new::<Sha256>(), MESSAGE)
            .context("creating RSA-OAEP setup ciphertext")?;
        let rsa_signing = RsaPssSigningKey::<Sha256>::new(rsa_private.clone());
        let rsa_verifying = RsaPssVerifyingKey::<Sha256>::new(rsa_public.clone());
        let rsa_signature = rsa_signing.sign_with_rng(&mut OsRng, MESSAGE);

        artifact_sizes_bytes.insert("rsa_2048.modulus".into(), rsa_public.size());
        artifact_sizes_bytes.insert("rsa_2048.oaep_ciphertext".into(), rsa_ciphertext.len());
        artifact_sizes_bytes.insert(
            "rsa_2048.pss_signature".into(),
            rsa_signature.to_vec().len(),
        );

        results.push(self.measure("classical-kem", "RSA-2048", "keygen", || {
            let pair = RsaPrivateKey::new(&mut OsRng, RSA_BITS)?;
            black_box(pair);
            Ok(())
        })?);
        results.push(
            self.measure("classical-kem", "RSA-2048-OAEP-SHA256", "encrypt", || {
                let ciphertext = rsa_public.encrypt(&mut OsRng, Oaep::new::<Sha256>(), MESSAGE)?;
                black_box(ciphertext);
                Ok(())
            })?,
        );
        results.push(
            self.measure("classical-kem", "RSA-2048-OAEP-SHA256", "decrypt", || {
                let plaintext = rsa_private.decrypt(Oaep::new::<Sha256>(), &rsa_ciphertext)?;
                black_box(plaintext);
                Ok(())
            })?,
        );
        results.push(
            self.measure("classical-signature", "RSA-2048-PSS-SHA256", "sign", || {
                let signature = rsa_signing.sign_with_rng(&mut OsRng, MESSAGE);
                black_box(signature);
                Ok(())
            })?,
        );
        results.push(self.measure(
            "classical-signature",
            "RSA-2048-PSS-SHA256",
            "verify",
            || {
                rsa_verifying.verify(MESSAGE, &rsa_signature)?;
                Ok(())
            },
        )?);

        // P-256 ECDH and ECDSA.
        let alice_secret = P256SecretKey::random(&mut OsRng);
        let bob_secret = P256SecretKey::random(&mut OsRng);
        let alice_public = alice_secret.public_key();
        let bob_public = bob_secret.public_key();
        let ecdsa_signing = P256SigningKey::random(&mut OsRng);
        let ecdsa_verifying = P256VerifyingKey::from(&ecdsa_signing);
        let ecdsa_signature: P256Signature = ecdsa_signing.sign(MESSAGE);

        artifact_sizes_bytes.insert(
            "p256.public_key_uncompressed".into(),
            alice_public.to_encoded_point(false).as_bytes().len(),
        );
        artifact_sizes_bytes.insert(
            "p256.ecdsa_signature".into(),
            ecdsa_signature.to_bytes().len(),
        );
        artifact_sizes_bytes.insert("p256.ecdh_shared_secret".into(), 32);

        results.push(self.measure("classical-kem", "P-256-ECDH", "keygen", || {
            let secret = P256SecretKey::random(&mut OsRng);
            black_box(secret.public_key());
            Ok(())
        })?);
        results.push(self.measure(
            "classical-kem",
            "P-256-ECDH",
            "derive_shared_secret",
            || {
                let shared =
                    diffie_hellman(alice_secret.to_nonzero_scalar(), bob_public.as_affine());
                black_box(shared);
                Ok(())
            },
        )?);
        results.push(
            self.measure("classical-signature", "P-256-ECDSA", "keygen", || {
                let key = P256SigningKey::random(&mut OsRng);
                black_box(key);
                Ok(())
            })?,
        );
        results.push(
            self.measure("classical-signature", "P-256-ECDSA", "sign", || {
                let signature: P256Signature = ecdsa_signing.sign(MESSAGE);
                black_box(signature);
                Ok(())
            })?,
        );
        results.push(
            self.measure("classical-signature", "P-256-ECDSA", "verify", || {
                ecdsa_verifying.verify(MESSAGE, &ecdsa_signature)?;
                Ok(())
            })?,
        );

        // ML-KEM-768.
        let kem = oqs::kem::Kem::new(oqs::kem::Algorithm::MlKem768)
            .map_err(|error| anyhow!("ML-KEM-768 is unavailable in this liboqs build: {error}"))?;
        let (kem_public, kem_secret) =
            kem.keypair().context("creating ML-KEM-768 setup keypair")?;
        let (kem_ciphertext, kem_shared_secret) = kem
            .encapsulate(&kem_public)
            .context("creating ML-KEM-768 setup ciphertext")?;
        let decapsulated_secret = kem
            .decapsulate(&kem_secret, &kem_ciphertext)
            .context("checking ML-KEM-768 decapsulation")?;
        if kem_shared_secret != decapsulated_secret {
            return Err(anyhow!(
                "ML-KEM-768 encapsulation/decapsulation self-check failed"
            ));
        }

        artifact_sizes_bytes.insert("ml_kem_768.public_key".into(), kem.length_public_key());
        artifact_sizes_bytes.insert("ml_kem_768.secret_key".into(), kem.length_secret_key());
        artifact_sizes_bytes.insert("ml_kem_768.ciphertext".into(), kem.length_ciphertext());
        artifact_sizes_bytes.insert(
            "ml_kem_768.shared_secret".into(),
            kem.length_shared_secret(),
        );

        results.push(
            self.measure("post-quantum-kem", "ML-KEM-768", "keygen", || {
                let pair = kem.keypair()?;
                black_box(pair);
                Ok(())
            })?,
        );
        results.push(
            self.measure("post-quantum-kem", "ML-KEM-768", "encapsulate", || {
                let encapsulated = kem.encapsulate(&kem_public)?;
                black_box(encapsulated);
                Ok(())
            })?,
        );
        results.push(
            self.measure("post-quantum-kem", "ML-KEM-768", "decapsulate", || {
                let shared = kem.decapsulate(&kem_secret, &kem_ciphertext)?;
                black_box(shared);
                Ok(())
            })?,
        );

        // ML-DSA-65.
        let mldsa = oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa65)
            .map_err(|error| anyhow!("ML-DSA-65 is unavailable in this liboqs build: {error}"))?;
        let (mldsa_public, mldsa_secret) = mldsa
            .keypair()
            .context("creating ML-DSA-65 setup keypair")?;
        let mldsa_signature = mldsa
            .sign(MESSAGE, &mldsa_secret)
            .context("creating ML-DSA-65 setup signature")?;
        mldsa
            .verify(MESSAGE, &mldsa_signature, &mldsa_public)
            .context("checking ML-DSA-65 signature verification")?;

        artifact_sizes_bytes.insert("ml_dsa_65.public_key".into(), mldsa.length_public_key());
        artifact_sizes_bytes.insert("ml_dsa_65.secret_key".into(), mldsa.length_secret_key());
        artifact_sizes_bytes.insert("ml_dsa_65.signature".into(), mldsa_signature.as_ref().len());

        results.push(
            self.measure("post-quantum-signature", "ML-DSA-65", "keygen", || {
                let pair = mldsa.keypair()?;
                black_box(pair);
                Ok(())
            })?,
        );
        results.push(
            self.measure("post-quantum-signature", "ML-DSA-65", "sign", || {
                let signature = mldsa.sign(MESSAGE, &mldsa_secret)?;
                black_box(signature);
                Ok(())
            })?,
        );
        results.push(
            self.measure("post-quantum-signature", "ML-DSA-65", "verify", || {
                mldsa.verify(MESSAGE, &mldsa_signature, &mldsa_public)?;
                Ok(())
            })?,
        );

        let timestamp_unix_seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before Unix epoch")?
            .as_secs();
        let logical_cpus = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);

        Ok(BenchmarkReport {
            schema_version: 1,
            timestamp_unix_seconds,
            system: SystemInfo {
                operating_system: std::env::consts::OS,
                architecture: std::env::consts::ARCH,
                logical_cpus,
            },
            configuration: self.config.clone(),
            artifact_sizes_bytes,
            results,
            interpretation: vec![
                "Measurements are local primitive-operation microbenchmarks, not full TLS or protocol handshakes.".into(),
                "Key generation, encapsulation/decapsulation, signing, and verification are measured separately.".into(),
                "RSA-OAEP key transport and ML-KEM are related migration roles, but their APIs and protocol costs are not identical.".into(),
                "P-256 ECDH migration should be evaluated as hybrid X25519 + ML-KEM-768 during transition.".into(),
                "Run on the same host, compiler, power profile, and build mode before comparing results.".into(),
            ],
        })
    }

    fn measure<F>(
        &self,
        family: &str,
        algorithm: &str,
        operation: &str,
        mut action: F,
    ) -> Result<BenchmarkResult>
    where
        F: FnMut() -> Result<()>,
    {
        for _ in 0..self.config.warmup {
            action().with_context(|| format!("warm-up failed: {algorithm} {operation}"))?;
        }

        let mut samples = Vec::with_capacity(self.config.iterations);
        for _ in 0..self.config.iterations {
            let start = Instant::now();
            action().with_context(|| format!("benchmark failed: {algorithm} {operation}"))?;
            samples.push(start.elapsed().as_nanos().min(u64::MAX as u128) as u64);
        }

        samples.sort_unstable();
        let total_ns: u128 = samples.iter().map(|sample| u128::from(*sample)).sum();
        let mean_ns = total_ns as f64 / samples.len() as f64;
        let median_ns = percentile(&samples, 0.50);
        let p95_ns = percentile(&samples, 0.95);

        Ok(BenchmarkResult {
            family: family.to_string(),
            algorithm: algorithm.to_string(),
            operation: operation.to_string(),
            iterations: self.config.iterations,
            mean_ns,
            median_ns,
            p95_ns,
            min_ns: *samples.first().unwrap_or(&0),
            max_ns: *samples.last().unwrap_or(&0),
            operations_per_second: if mean_ns > 0.0 {
                1_000_000_000.0 / mean_ns
            } else {
                0.0
            },
        })
    }
}

fn percentile(sorted_samples: &[u64], percentile: f64) -> u64 {
    if sorted_samples.is_empty() {
        return 0;
    }
    let index = ((sorted_samples.len() - 1) as f64 * percentile).ceil() as usize;
    sorted_samples[index.min(sorted_samples.len() - 1)]
}

fn print_summary(report: &BenchmarkReport) {
    println!("QuantaGuard classical vs PQC benchmark");
    println!(
        "Host: {} / {} ({} logical CPUs)",
        report.system.operating_system, report.system.architecture, report.system.logical_cpus
    );
    println!(
        "Samples: {} per operation, {} warm-up",
        report.configuration.iterations, report.configuration.warmup
    );
    println!();
    println!(
        "{:<25} {:<24} {:<22} {:>12} {:>12}",
        "Family", "Algorithm", "Operation", "Median µs", "P95 µs"
    );
    println!("{}", "-".repeat(99));
    for result in &report.results {
        println!(
            "{:<25} {:<24} {:<22} {:>12.2} {:>12.2}",
            result.family,
            result.algorithm,
            result.operation,
            result.median_ns as f64 / 1_000.0,
            result.p95_ns as f64 / 1_000.0
        );
    }
    println!();
    println!("Artifact sizes (bytes):");
    for (name, size) in &report.artifact_sizes_bytes {
        println!("  {name:<38} {size}");
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.iterations == 0 {
        return Err(anyhow!("--iterations must be at least 1"));
    }
    let config = BenchmarkConfig {
        iterations: args.iterations,
        warmup: args.warmup,
    };
    let report = BenchmarkSuite::new(config).run()?;
    print_summary(&report);

    if let Some(path) = args.output {
        let json = serde_json::to_string_pretty(&report)?;
        fs::write(&path, json)
            .with_context(|| format!("writing benchmark report to {}", path.display()))?;
        println!();
        println!("JSON report written to {}", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::percentile;

    #[test]
    fn percentile_uses_nearest_rank_for_sorted_samples() {
        let samples = [10, 20, 30, 40, 50];
        assert_eq!(percentile(&samples, 0.50), 30);
        assert_eq!(percentile(&samples, 0.95), 50);
    }

    #[test]
    fn percentile_handles_empty_samples() {
        assert_eq!(percentile(&[], 0.95), 0);
    }
}
