//! The safety gate: the demo refuses to send anything unless the deployed
//! program is a verified build of the expected source.
//!
//! 1. The program is owned by the upgradeable BPF loader, and its programdata
//!    executable hashes to `expected_hash`. The hash is computed the same way
//!    as `solana-verify get-program-hash`: SHA-256 of the programdata bytes
//!    after the 45-byte header, with trailing zero bytes stripped.
//! 2. OtterSec's verifier (`https://verify.osec.io/status/<program>`) reports
//!    `"is_verified": true`, and its `on_chain_hash` equals `expected_hash`.

use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;

use crate::pq::hex;
use crate::qvault::sha256;

const BPF_LOADER_UPGRADEABLE: Pubkey = Pubkey::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
/// `UpgradeableLoaderState::ProgramData` header: tag u32 ‖ slot u64 ‖ Option<Pubkey>.
const PROGRAMDATA_HEADER: usize = 4 + 8 + 1 + 32;

pub struct OnChain {
    pub programdata: Pubkey,
    pub upgrade_authority: Option<Pubkey>,
    pub hash: String,
}

/// Reads the program and its programdata and hashes the executable.
pub fn on_chain_program(rpc: &RpcClient, program: &Pubkey) -> Result<OnChain, String> {
    let acc = rpc.get_account(program).map_err(|e| format!("program account: {e}"))?;
    if acc.owner != BPF_LOADER_UPGRADEABLE || !acc.executable {
        return Err("program is not an executable upgradeable-loader program".into());
    }
    // UpgradeableLoaderState::Program { programdata_address }: tag 2.
    if acc.data.len() < 36 || acc.data[..4] != 2u32.to_le_bytes() {
        return Err("unexpected program account layout".into());
    }
    let programdata = Pubkey::new_from_array(acc.data[4..36].try_into().unwrap());
    let pd = rpc.get_account(&programdata).map_err(|e| format!("programdata account: {e}"))?;
    if pd.data.len() < PROGRAMDATA_HEADER || pd.data[..4] != 3u32.to_le_bytes() {
        return Err("unexpected programdata layout".into());
    }
    let upgrade_authority = (pd.data[12] == 1).then(|| Pubkey::new_from_array(pd.data[13..45].try_into().unwrap()));
    let mut exe = &pd.data[PROGRAMDATA_HEADER..];
    while let [rest @ .., 0] = exe {
        exe = rest;
    }
    Ok(OnChain { programdata, upgrade_authority, hash: hex(&sha256(&[exe])) })
}

/// Extracts `"field":<value>` from a flat JSON object (no nesting needed here).
fn json_field<'a>(json: &'a str, field: &str) -> Option<&'a str> {
    let key = format!("\"{field}\"");
    let at = json.find(&key)? + key.len();
    let rest = json[at..].trim_start().strip_prefix(':')?.trim_start();
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    Some(rest[..end].trim().trim_matches('"'))
}

/// Queries the OtterSec verification API through `curl`.
pub fn osec_status(program: &Pubkey) -> Result<(bool, String, String), String> {
    let url = format!("https://verify.osec.io/status/{program}");
    let out = std::process::Command::new("curl")
        .args(["-sS", "--max-time", "30", &url])
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    let body = String::from_utf8_lossy(&out.stdout).to_string();
    let verified = json_field(&body, "is_verified") == Some("true");
    let on_chain = json_field(&body, "on_chain_hash").unwrap_or("").to_string();
    let commit = json_field(&body, "commit").unwrap_or("").to_string();
    Ok((verified, on_chain, commit))
}

/// Runs both checks; `Err` means "do not send anything".
pub fn require_verified(rpc: &RpcClient, program: &Pubkey, expected_hash: &str) -> Result<OnChain, String> {
    let expected = expected_hash.trim().to_lowercase();
    let chain = on_chain_program(rpc, program)?;
    println!("on-chain program hash : {}", chain.hash);
    println!("expected build hash   : {expected}");
    if chain.hash != expected {
        return Err("on-chain executable hash != expected verifiable-build hash".into());
    }
    let (verified, osec_hash, commit) = osec_status(program)?;
    println!("OtterSec is_verified  : {verified} (on_chain_hash {osec_hash}, commit {commit})");
    if !verified {
        return Err("OtterSec does not report the program as verified".into());
    }
    if osec_hash.to_lowercase() != expected {
        return Err("OtterSec's on_chain_hash != expected hash".into());
    }
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use super::json_field;

    #[test]
    fn parses_status_json() {
        let body = r#"{"is_verified":true,"message":"On chain program verified","on_chain_hash":"abc","executable_hash":"abc","last_verified_at":"2026-12-05T00:00:00","repo_url":"https://github.com/x/y/tree/123","commit":"123"}"#;
        assert_eq!(json_field(body, "is_verified"), Some("true"));
        assert_eq!(json_field(body, "on_chain_hash"), Some("abc"));
        assert_eq!(json_field(body, "commit"), Some("123"));
        assert_eq!(json_field(r#"{"is_verified": false}"#, "is_verified"), Some("false"));
    }
}
