#![forbid(unsafe_code)]

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::io::{self, BufRead, Read, Write};
use std::time::Instant;

const PROTOCOL_VERSION: &str = "cofferpresser-driver/v0";
const DRIVER_ID: &str = "rust-ed25519-dalek";
const DRIVER_VERSION: &str = "0.1.0";

const ACCEPTED_SUITE: &str =
    "urn:3leaps:crucible:identity-evidence:proof-suite:ed25519-rfc8032-strict:v0";
const ACCEPTED_KEY_REP: &str = "urn:3leaps:crucible:identity-evidence:key-rep:ed25519-raw:v0";

const MODE_STRICT: &str = "ed25519-rfc8032-strict";
const MODE_DALEK_DEFAULT: &str = "ed25519-dalek-default";

// p = 2^255 - 19 in little-endian 32 bytes: ed ff ff ... ff 7f
const FIELD_PRIME_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

#[derive(Deserialize)]
struct HelloMsg {
    protocol: String,
    #[serde(rename = "type")]
    msg_type: String,
    requested_mode: String,
}

#[derive(Serialize)]
struct EngineInfo {
    library_name: &'static str,
    library_version: &'static str,
    curve_backend: &'static str,
    native_lineage: &'static str,
    acceleration_path: &'static str,
    toolchain: &'static str,
}

#[derive(Serialize)]
struct HelloAck<'a> {
    protocol: &'static str,
    #[serde(rename = "type")]
    msg_type: &'static str,
    driver_id: &'static str,
    driver_version: &'static str,
    selected_mode: &'a str,
    engine: EngineInfo,
    capabilities: Vec<String>,
}

#[derive(Deserialize)]
struct MsgTypeProbe {
    #[serde(rename = "type")]
    msg_type: String,
}

#[derive(Deserialize)]
struct CaseRequest {
    seq: usize,
    case_id: String,
    #[serde(default)]
    case_layer: String,
    operation: String,
    #[serde(default)]
    proof_suite_id: String,
    #[serde(default)]
    key_representation_id: String,
    #[serde(default)]
    expected_domain: String,
    #[serde(default)]
    public_key_hex: String,
    #[serde(default)]
    public_key_digest: String,
    #[serde(default)]
    transcript_hex: String,
    #[serde(default)]
    signature_hex: String,
    #[serde(default)]
    iterations: usize,
}

#[derive(Serialize)]
struct CaseResponse {
    #[serde(rename = "type")]
    msg_type: &'static str,
    seq: usize,
    case_id: String,
    disposition: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal_code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    driver_elapsed_ns: u128,
}

#[derive(Deserialize)]
struct EnvelopeProbe {
    domain: String,
    #[serde(default)]
    public_key_digest: String,
}

fn is_y_canonical_and_not_neg_zero(bytes: &[u8; 32]) -> Result<(), &'static str> {
    // Reject -0: y == 0 with sign bit 1.
    if bytes[..31].iter().all(|&b| b == 0) && bytes[31] == 0x80 {
        return Err("non-canonical -0 encoding");
    }
    let mut y = *bytes;
    y[31] &= 0x7f;
    // Little-endian comparison: compare from MSB (index 31) down to 0 against p = 2^255 - 19.
    for i in (0..32).rev() {
        if y[i] < FIELD_PRIME_LE[i] {
            return Ok(());
        }
        if y[i] > FIELD_PRIME_LE[i] {
            return Err("non-canonical field element y >= p");
        }
    }
    Err("non-canonical field element y == p")
}

fn check_canonical_non_small_order_point(bytes: &[u8; 32]) -> Result<(), &'static str> {
    is_y_canonical_and_not_neg_zero(bytes)?;
    let compressed = CompressedEdwardsY(*bytes);
    let pt = compressed.decompress().ok_or("point not on curve")?;
    if pt.compress().to_bytes() != *bytes {
        return Err("recompressed point bytes differ from input");
    }
    if pt.is_small_order() {
        return Err("small-order point ([8]P == identity)");
    }
    Ok(())
}

fn compute_public_key_digest(key_rep_id: &str, pubkey: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"3leaps-public-key-digest-v0\x00");
    hasher.update(key_rep_id.as_bytes());
    hasher.update([0x00]);
    hasher.update(pubkey);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn evaluate_case(mode: &str, req: CaseRequest) -> CaseResponse {
    let start = Instant::now();
    let finish = |disp: &'static str,
                  code: Option<&'static str>,
                  detail: Option<&str>,
                  elapsed: u128| CaseResponse {
        msg_type: "case_response",
        seq: req.seq,
        case_id: req.case_id.clone(),
        disposition: disp,
        refusal_code: code,
        detail: detail.map(String::from),
        driver_elapsed_ns: elapsed,
    };

    if req.operation != "verify-detached" && req.operation != "decode-public-key" {
        return finish(
            "unsupported",
            Some("unsupported-operation"),
            Some("operation not supported"),
            start.elapsed().as_nanos(),
        );
    }

    // Precedence Step 1: Suite and key-representation pins.
    if req.operation == "verify-detached" && req.proof_suite_id != ACCEPTED_SUITE {
        return finish(
            "rejected",
            Some("unsupported-crypto-suite"),
            Some("unaccepted proof_suite_id"),
            start.elapsed().as_nanos(),
        );
    }
    if req.key_representation_id != ACCEPTED_KEY_REP {
        return finish(
            "rejected",
            Some("unsupported-key-representation"),
            Some("unaccepted key_representation_id"),
            start.elapsed().as_nanos(),
        );
    }

    let msg_bytes = match hex::decode(&req.transcript_hex) {
        Ok(b) => b,
        Err(_) => {
            return finish(
                "rejected",
                Some("proof-malformed"),
                Some("invalid transcript hex"),
                start.elapsed().as_nanos(),
            )
        }
    };

    // Precedence Step 2: Signed transcript.domain == expected_domain on Layer-2 cases.
    let mut env_pk_digest = String::new();
    if req.case_layer == "L2" {
        let env: EnvelopeProbe = match serde_json::from_slice(&msg_bytes) {
            Ok(e) => e,
            Err(_) => {
                return finish(
                    "rejected",
                    Some("domain-mismatch"),
                    Some("invalid L2 envelope JSON"),
                    start.elapsed().as_nanos(),
                )
            }
        };
        if env.domain != req.expected_domain {
            return finish(
                "rejected",
                Some("domain-mismatch"),
                Some("transcript.domain != expected_domain"),
                start.elapsed().as_nanos(),
            );
        }
        env_pk_digest = env.public_key_digest;
    }

    // Precedence Step 3: Public key representation check.
    let pk_vec = match hex::decode(&req.public_key_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => {
            return finish(
                "rejected",
                Some("key-malformed"),
                Some("public key length != 32"),
                start.elapsed().as_nanos(),
            )
        }
    };
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pk_vec);

    let vk = match mode {
        MODE_STRICT => {
            if let Err(reason) = check_canonical_non_small_order_point(&pk_arr) {
                return finish(
                    "rejected",
                    Some("key-malformed"),
                    Some(reason),
                    start.elapsed().as_nanos(),
                );
            }
            match VerifyingKey::from_bytes(&pk_arr) {
                Ok(v) if !v.is_weak() => v,
                _ => {
                    return finish(
                        "rejected",
                        Some("key-malformed"),
                        Some("dalek VerifyingKey rejected or weak"),
                        start.elapsed().as_nanos(),
                    )
                }
            }
        }
        MODE_DALEK_DEFAULT => match VerifyingKey::from_bytes(&pk_arr) {
            Ok(v) => v,
            Err(_) => {
                return finish(
                    "rejected",
                    Some("key-malformed"),
                    Some("dalek VerifyingKey::from_bytes off-curve"),
                    start.elapsed().as_nanos(),
                )
            }
        },
        _ => unreachable!(),
    };

    if req.operation == "decode-public-key" {
        return finish("accepted", None, None, start.elapsed().as_nanos());
    }

    // Precedence Step 4: public_key_digest check on Layer-2 cases.
    if req.case_layer == "L2" {
        let expected_digest = compute_public_key_digest(&req.key_representation_id, &pk_arr);
        if req.public_key_digest != expected_digest
            || (!env_pk_digest.is_empty() && env_pk_digest != expected_digest)
        {
            return finish(
                "rejected",
                Some("public-key-digest-mismatch"),
                Some("public_key_digest mismatch"),
                start.elapsed().as_nanos(),
            );
        }
    }

    // Precedence Step 5: Signature length check.
    let sig_vec = match hex::decode(&req.signature_hex) {
        Ok(b) if b.len() == 64 => b,
        _ => {
            return finish(
                "rejected",
                Some("proof-malformed"),
                Some("signature length != 64"),
                start.elapsed().as_nanos(),
            )
        }
    };
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_vec);
    let mut r_arr = [0u8; 32];
    r_arr.copy_from_slice(&sig_arr[..32]);
    let mut s_arr = [0u8; 32];
    s_arr.copy_from_slice(&sig_arr[32..]);

    let iters = req.iterations.max(1);
    let verify_start = Instant::now();
    let mut verified = false;
    let mut fail_detail: &'static str = "";

    for _ in 0..iters {
        match mode {
            MODE_STRICT => {
                // Explicit canonical R byte check (verify_strict point comparison alone does not enforce canonical R bytes).
                if let Err(reason) = check_canonical_non_small_order_point(&r_arr) {
                    verified = false;
                    fail_detail = reason;
                    break;
                }
                if Option::<Scalar>::from(Scalar::from_canonical_bytes(s_arr)).is_none() {
                    verified = false;
                    fail_detail = "S >= L";
                    break;
                }
                let sig = Signature::from_bytes(&sig_arr);
                match vk.verify_strict(&msg_bytes, &sig) {
                    Ok(()) => verified = true,
                    Err(_) => {
                        verified = false;
                        fail_detail = "verify_strict equation mismatch";
                    }
                }
            }
            MODE_DALEK_DEFAULT => {
                // ed25519-dalek v2 Verifier::verify implements ZIP-215 cofactored verification (legacy_compatibility OFF).
                if Option::<Scalar>::from(Scalar::from_canonical_bytes(s_arr)).is_none() {
                    verified = false;
                    fail_detail = "S >= L";
                    break;
                }
                let sig = Signature::from_bytes(&sig_arr);
                match vk.verify(&msg_bytes, &sig) {
                    Ok(()) => verified = true,
                    Err(_) => {
                        verified = false;
                        fail_detail = "dalek verify returned Err";
                    }
                }
            }
            _ => unreachable!(),
        }
    }
    let elapsed = verify_start.elapsed().as_nanos();
    if !verified {
        return finish(
            "rejected",
            Some("proof-invalid"),
            Some(fail_detail),
            elapsed,
        );
    }
    finish("accepted", None, None, elapsed)
}

fn run_scratch_sign(mixed_r: bool) {
    #[derive(Deserialize)]
    struct ScratchIn {
        seed_hex: String,
        message_hex: String,
    }
    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() {
        std::process::exit(2);
    }
    let parsed: ScratchIn = match serde_json::from_str(&input) {
        Ok(v) => v,
        Err(_) => std::process::exit(2),
    };
    let seed_vec = match hex::decode(&parsed.seed_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => std::process::exit(2),
    };
    let msg = match hex::decode(&parsed.message_hex) {
        Ok(b) => b,
        Err(_) => std::process::exit(2),
    };
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_vec);
    if mixed_r {
        let mut s_wide = [0u8; 64];
        s_wide[..32].copy_from_slice(&seed);
        s_wide[32..].copy_from_slice(&seed);
        let s_scalar = Scalar::from_bytes_mod_order_wide(&s_wide);

        let mut rh = Sha256::new();
        rh.update(b"mixed-r-nonce\x00");
        rh.update(seed);
        let r_seed = rh.finalize();
        let mut r_wide = [0u8; 64];
        r_wide[..32].copy_from_slice(&r_seed);
        r_wide[32..].copy_from_slice(&r_seed);
        let r_scalar = Scalar::from_bytes_mod_order_wide(&r_wide);

        let a_pt = ED25519_BASEPOINT_POINT * s_scalar;
        let t2_bytes =
            hex::decode("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
                .unwrap_or_else(|_| std::process::exit(2));
        let mut t2_arr = [0u8; 32];
        t2_arr.copy_from_slice(&t2_bytes);
        let t2_pt = CompressedEdwardsY(t2_arr)
            .decompress()
            .unwrap_or_else(|| std::process::exit(2));
        let r_pt = (ED25519_BASEPOINT_POINT * r_scalar) + t2_pt;
        let a_bytes = a_pt.compress().to_bytes();
        let r_bytes = r_pt.compress().to_bytes();

        let mut kh = Sha512::new();
        kh.update(r_bytes);
        kh.update(a_bytes);
        kh.update(&msg);
        let k_digest = kh.finalize();
        let mut k_wide = [0u8; 64];
        k_wide.copy_from_slice(&k_digest);
        let k_scalar = Scalar::from_bytes_mod_order_wide(&k_wide);
        let s_out = (k_scalar * s_scalar) + r_scalar;

        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&r_bytes);
        sig_bytes[32..].copy_from_slice(&s_out.to_bytes());
        let out = serde_json::json!({
            "public_key_hex": hex::encode(a_bytes),
            "signature_hex": hex::encode(sig_bytes),
        });
        println!("{}", out);
        return;
    }
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let sig = sk.sign(&msg);
    let out = serde_json::json!({
        "public_key_hex": hex::encode(vk.to_bytes()),
        "signature_hex": hex::encode(sig.to_bytes()),
    });
    println!("{}", out);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && (args[1] == "--scratch-sign" || args[1] == "--scratch-sign-mixed-r") {
        run_scratch_sign(args[1] == "--scratch-sign-mixed-r");
        return;
    }

    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    let first_line = match lines.next() {
        Some(Ok(l)) => l,
        _ => std::process::exit(1),
    };
    let hello: HelloMsg = match serde_json::from_str::<HelloMsg>(&first_line) {
        Ok(h) if h.protocol == PROTOCOL_VERSION && h.msg_type == "hello" => h,
        _ => {
            eprintln!("invalid hello handshake");
            std::process::exit(2);
        }
    };
    if hello.requested_mode != MODE_STRICT && hello.requested_mode != MODE_DALEK_DEFAULT {
        eprintln!("unsupported requested_mode: {}", hello.requested_mode);
        std::process::exit(2);
    }

    let ack = HelloAck {
        protocol: PROTOCOL_VERSION,
        msg_type: "hello_ack",
        driver_id: DRIVER_ID,
        driver_version: DRIVER_VERSION,
        selected_mode: &hello.requested_mode,
        engine: EngineInfo {
            library_name: "ed25519-dalek",
            library_version: "2.2.0",
            curve_backend: "curve25519-dalek/4.1.3",
            native_lineage: "dalek-rust",
            acceleration_path: "u64-backend-fast",
            toolchain: "rustc",
        },
        capabilities: vec![
            "op:verify-detached".to_string(),
            "op:decode-public-key".to_string(),
            format!("key-rep:{ACCEPTED_KEY_REP}"),
            format!("proof-suite:{ACCEPTED_SUITE}"),
        ],
    };
    let ack_line = serde_json::to_string(&ack).unwrap_or_else(|_| std::process::exit(1));
    if writeln!(out, "{ack_line}").is_err() || out.flush().is_err() {
        std::process::exit(1);
    }

    for line_res in lines {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => std::process::exit(1),
        };
        let probe: MsgTypeProbe = match serde_json::from_str(&line) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("malformed JSON frame: {e}");
                std::process::exit(2);
            }
        };
        if probe.msg_type == "goodbye" {
            return;
        }
        if probe.msg_type != "case_request" {
            eprintln!("unexpected frame type: {}", probe.msg_type);
            std::process::exit(2);
        }
        let req: CaseRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("malformed case_request: {e}");
                std::process::exit(2);
            }
        };
        let resp = evaluate_case(&hello.requested_mode, req);
        let resp_line = serde_json::to_string(&resp).unwrap_or_else(|_| std::process::exit(1));
        if writeln!(out, "{resp_line}").is_err() || out.flush().is_err() {
            std::process::exit(1);
        }
    }
}
