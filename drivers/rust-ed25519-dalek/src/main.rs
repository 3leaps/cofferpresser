#![forbid(unsafe_code)]

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::io::{self, BufRead, Read, Write};
use std::time::Instant;

const PROTOCOL_VERSION: &str = "cofferpresser-driver/v0";
const DRIVER_ID: &str = "rust-ed25519-dalek";
const DRIVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const ACCEPTED_SUITE: &str =
    "urn:3leaps:crucible:identity-evidence:proof-suite:ed25519-rfc8032-strict:v0";
const ACCEPTED_KEY_REP: &str = "urn:3leaps:crucible:identity-evidence:key-rep:ed25519-raw:v0";

const MODE_STRICT: &str = "ed25519-rfc8032-strict";
const MODE_DALEK_DEFAULT: &str = "ed25519-dalek-default";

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

struct StrictL2Envelope {
    domain: String,
    proof_suite_id: String,
    key_representation_id: String,
    public_key_digest: String,
}

fn parse_strict_l2_envelope(msg_bytes: &[u8]) -> Option<StrictL2Envelope> {
    let val: serde_json::Value = serde_json::from_slice(msg_bytes).ok()?;
    let obj = val.as_object()?;
    let domain = obj.get("domain")?.as_str()?.to_string();
    if domain.is_empty() {
        return None;
    }
    let get_opt_str = |k: &str| -> String {
        obj.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    Some(StrictL2Envelope {
        domain,
        proof_suite_id: get_opt_str("proof_suite_id"),
        key_representation_id: get_opt_str("key_representation_id"),
        public_key_digest: get_opt_str("public_key_digest"),
    })
}

fn check_y_lt_field_prime(bytes: &[u8; 32]) -> Result<(), &'static str> {
    let mut y = *bytes;
    y[31] &= 0x7f;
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
    check_y_lt_field_prime(bytes)?;
    let compressed = CompressedEdwardsY(*bytes);
    let pt = compressed.decompress().ok_or("point not on curve")?;
    // Rejects RFC 8032 §5.1.3 non-canonical -0 (x == 0 with sign bit 1: y = 1 or y = p - 1).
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

    // Precedence Step 1: Request suite and key-representation pins.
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

    // Precedence Step 2 (Layer-2): Decode signed envelope, verify domain == expected_domain,
    // and bind signed proof_suite_id and key_representation_id to request context.
    let mut l2_pk_digest = String::new();
    let mut msg_bytes: Vec<u8> = Vec::new();
    if req.case_layer == "L2" {
        msg_bytes = match hex::decode(&req.transcript_hex) {
            Ok(b) => b,
            Err(_) => {
                return finish(
                    "rejected",
                    Some("domain-mismatch"),
                    Some("invalid L2 transcript hex"),
                    start.elapsed().as_nanos(),
                )
            }
        };
        let env = match parse_strict_l2_envelope(&msg_bytes) {
            Some(e) => e,
            None => {
                return finish(
                    "rejected",
                    Some("domain-mismatch"),
                    Some("invalid L2 envelope JSON or missing domain"),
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
        if req.operation == "verify-detached" && env.proof_suite_id != req.proof_suite_id {
            return finish(
                "rejected",
                Some("unsupported-crypto-suite"),
                Some("signed transcript.proof_suite_id != request proof_suite_id"),
                start.elapsed().as_nanos(),
            );
        }
        if env.key_representation_id != req.key_representation_id {
            return finish(
                "rejected",
                Some("unsupported-key-representation"),
                Some("signed transcript.key_representation_id != request key_representation_id"),
                start.elapsed().as_nanos(),
            );
        }
        l2_pk_digest = env.public_key_digest;
    }

    // Precedence Step 3: Public key representation check (evaluated BEFORE signature or L1 message hex).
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

    // Precedence Step 4 (Layer-2): Require non-empty signed public_key_digest AND sideband public_key_digest
    // to both equal the computed domain-separated digest (no empty-string exemption).
    if req.case_layer == "L2" {
        let expected_digest = compute_public_key_digest(&req.key_representation_id, &pk_arr);
        if req.public_key_digest != expected_digest || l2_pk_digest != expected_digest {
            return finish(
                "rejected",
                Some("public-key-digest-mismatch"),
                Some("public_key_digest mismatch or missing in signed envelope"),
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

    // Precedence Step 6: Decode L1 message bytes and evaluate R, S, and verification equation.
    if req.case_layer != "L2" {
        msg_bytes = match hex::decode(&req.transcript_hex) {
            Ok(b) => b,
            Err(_) => {
                return finish(
                    "rejected",
                    Some("proof-invalid"),
                    Some("invalid L1 transcript hex"),
                    start.elapsed().as_nanos(),
                )
            }
        };
    }

    let iters = req.iterations.max(1);
    let verify_start = Instant::now();
    let mut verified = false;
    let mut fail_detail: &'static str = "";

    for _ in 0..iters {
        match mode {
            MODE_STRICT => {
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
                // ed25519-dalek 3.0.0 Verifier::verify computes compressed R_expected = [S]B - [k]A
                // and compares bytes without rejecting small-order A/R (legacy_compatibility OFF);
                // it is NOT ZIP-215 cofactored verification.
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

fn run_scratch_sign(flag_mode: &str) {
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

    if flag_mode == "--scratch-sign-small-r" || flag_mode == "--scratch-sign-neg-zero-r" {
        let mut s_wide = [0u8; 64];
        s_wide[..32].copy_from_slice(&seed);
        s_wide[32..].copy_from_slice(&seed);
        let s_scalar = Scalar::from_bytes_mod_order_wide(&s_wide);
        let a_pt = ED25519_BASEPOINT_POINT * s_scalar;
        let a_bytes = a_pt.compress().to_bytes();
        let mut r_bytes = EdwardsPoint::identity().compress().to_bytes();
        if flag_mode == "--scratch-sign-neg-zero-r" {
            // Non-canonical RFC 8032 §5.1.3 -0 encoding of identity (y = 1, x = 0, sign = 1).
            r_bytes[31] |= 0x80;
        }

        let mut kh = Sha512::new();
        kh.update(r_bytes);
        kh.update(a_bytes);
        kh.update(&msg);
        let k_digest = kh.finalize();
        let mut k_wide = [0u8; 64];
        k_wide.copy_from_slice(&k_digest);
        let k_scalar = Scalar::from_bytes_mod_order_wide(&k_wide);
        let s_out = k_scalar * s_scalar;

        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&r_bytes);
        sig_bytes[32..].copy_from_slice(&s_out.to_bytes());
        let out = serde_json::json!({
            "public_key_hex": hex::encode(a_bytes),
            "signature_hex": hex::encode(sig_bytes),
        });
        println!("{out}");
        return;
    }

    if flag_mode == "--scratch-sign-mixed-r" {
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
        println!("{out}");
        return;
    }

    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let sig = sk.sign(&msg);
    let out = serde_json::json!({
        "public_key_hex": hex::encode(vk.to_bytes()),
        "signature_hex": hex::encode(sig.to_bytes()),
    });
    println!("{out}");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2
        && (args[1] == "--scratch-sign"
            || args[1] == "--scratch-sign-mixed-r"
            || args[1] == "--scratch-sign-small-r"
            || args[1] == "--scratch-sign-neg-zero-r")
    {
        run_scratch_sign(&args[1]);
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
            library_version: "3.0.0",
            curve_backend: "curve25519-dalek/5.1.0",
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

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_TEST1_PK: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const RFC_TEST1_SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    const IDENTITY_HEX: &str = "0100000000000000000000000000000000000000000000000000000000000000";
    const OFF_CURVE_HEX: &str = "0200000000000000000000000000000000000000000000000000000000000000";

    fn base_req() -> CaseRequest {
        CaseRequest {
            seq: 1,
            case_id: "test".to_string(),
            case_layer: "L1".to_string(),
            operation: "verify-detached".to_string(),
            proof_suite_id: ACCEPTED_SUITE.to_string(),
            key_representation_id: ACCEPTED_KEY_REP.to_string(),
            expected_domain: String::new(),
            public_key_hex: RFC_TEST1_PK.to_string(),
            public_key_digest: String::new(),
            transcript_hex: String::new(),
            signature_hex: RFC_TEST1_SIG.to_string(),
            iterations: 1,
        }
    }

    #[test]
    fn rfc8032_test1_accepted_in_strict_and_default() {
        for mode in [MODE_STRICT, MODE_DALEK_DEFAULT] {
            let resp = evaluate_case(mode, base_req());
            assert_eq!(resp.disposition, "accepted");
        }
    }

    #[test]
    fn small_order_pubkey_rejected_strict_accepted_default() {
        let mut req = base_req();
        req.public_key_hex = IDENTITY_HEX.to_string();
        req.transcript_hex = hex::encode(b"Zcash");
        req.signature_hex = format!(
            "{IDENTITY_HEX}0000000000000000000000000000000000000000000000000000000000000000"
        );
        let strict_resp = evaluate_case(MODE_STRICT, req);
        assert_eq!(strict_resp.disposition, "rejected");
        assert_eq!(strict_resp.refusal_code, Some("key-malformed"));

        let mut req2 = base_req();
        req2.public_key_hex = IDENTITY_HEX.to_string();
        req2.transcript_hex = hex::encode(b"Zcash");
        req2.signature_hex = format!(
            "{IDENTITY_HEX}0000000000000000000000000000000000000000000000000000000000000000"
        );
        let def_resp = evaluate_case(MODE_DALEK_DEFAULT, req2);
        assert_eq!(def_resp.disposition, "accepted");
    }

    #[test]
    fn decode_pubkey_rejects_off_curve_and_l2_binds_signed_fields() {
        let mut req = base_req();
        req.operation = "decode-public-key".to_string();
        req.proof_suite_id.clear();
        req.public_key_hex = OFF_CURVE_HEX.to_string();
        req.signature_hex.clear();
        for mode in [MODE_STRICT, MODE_DALEK_DEFAULT] {
            let r = evaluate_case(
                mode,
                CaseRequest {
                    seq: req.seq,
                    case_id: req.case_id.clone(),
                    case_layer: req.case_layer.clone(),
                    operation: req.operation.clone(),
                    proof_suite_id: req.proof_suite_id.clone(),
                    key_representation_id: req.key_representation_id.clone(),
                    expected_domain: String::new(),
                    public_key_hex: req.public_key_hex.clone(),
                    public_key_digest: String::new(),
                    transcript_hex: String::new(),
                    signature_hex: String::new(),
                    iterations: 1,
                },
            );
            assert_eq!(r.disposition, "rejected");
            assert_eq!(r.refusal_code, Some("key-malformed"));
        }

        let pk_vec = hex::decode(RFC_TEST1_PK).unwrap();
        let mut pk_arr = [0u8; 32];
        pk_arr.copy_from_slice(&pk_vec);
        let dig = compute_public_key_digest(ACCEPTED_KEY_REP, &pk_arr);
        let env_missing_dig = format!(
            r#"{{"domain":"3leaps.identity-evidence.evaluator.v0","key_representation_id":"{ACCEPTED_KEY_REP}","payload":{{"fixture_only":true}},"proof_suite_id":"{ACCEPTED_SUITE}"}}"#
        );
        let mut l2 = base_req();
        l2.case_layer = "L2".to_string();
        l2.expected_domain = "3leaps.identity-evidence.evaluator.v0".to_string();
        l2.public_key_digest = dig;
        l2.transcript_hex = hex::encode(env_missing_dig.as_bytes());
        let r_l2 = evaluate_case(MODE_STRICT, l2);
        assert_eq!(r_l2.disposition, "rejected");
        assert_eq!(r_l2.refusal_code, Some("public-key-digest-mismatch"));
    }

    #[test]
    fn order4_neg_zero_and_non_small_order_y_plus_p_encodings_discriminated() {
        // 1. 0000...0080 (y = 0, sign = 1) is canonical order-4 torsion, rejected via is_small_order.
        let mut order4 = [0u8; 32];
        order4[31] = 0x80;
        assert_eq!(
            check_canonical_non_small_order_point(&order4),
            Err("small-order point ([8]P == identity)")
        );

        // 2. True RFC 8032 §5.1.3 -0 encodings (y = 1, sign = 1 and y = p - 1, sign = 1) fail recompression.
        for neg_zero_hex in [
            "0100000000000000000000000000000000000000000000000000000000000080",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ] {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&hex::decode(neg_zero_hex).unwrap());
            assert_eq!(
                check_canonical_non_small_order_point(&arr),
                Err("recompressed point bytes differ from input")
            );

            let mut dreq = base_req();
            dreq.operation = "decode-public-key".to_string();
            dreq.proof_suite_id.clear();
            dreq.public_key_hex = neg_zero_hex.to_string();
            dreq.signature_hex.clear();
            let s = evaluate_case(MODE_STRICT, dreq);
            assert_eq!(s.disposition, "rejected");
            assert_eq!(s.refusal_code, Some("key-malformed"));
        }

        // 3. y = 3 + p < 2^255 (f0ff...ff7f) has !is_weak() in dalek, rejected only by y < p guard.
        let y_plus_p_hex = "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";
        let mut ypp = [0u8; 32];
        ypp.copy_from_slice(&hex::decode(y_plus_p_hex).unwrap());
        let vk = VerifyingKey::from_bytes(&ypp).expect("dalek accepts y + p < 2^255");
        assert!(!vk.is_weak());

        let mut dreq_strict = base_req();
        dreq_strict.operation = "decode-public-key".to_string();
        dreq_strict.proof_suite_id.clear();
        dreq_strict.public_key_hex = y_plus_p_hex.to_string();
        dreq_strict.signature_hex.clear();
        let rs = evaluate_case(MODE_STRICT, dreq_strict);
        assert_eq!(rs.disposition, "rejected");
        assert_eq!(rs.refusal_code, Some("key-malformed"));

        let mut dreq_def = base_req();
        dreq_def.operation = "decode-public-key".to_string();
        dreq_def.proof_suite_id.clear();
        dreq_def.public_key_hex = y_plus_p_hex.to_string();
        dreq_def.signature_hex.clear();
        let rd = evaluate_case(MODE_DALEK_DEFAULT, dreq_def);
        assert_eq!(rd.disposition, "accepted");
    }
}
