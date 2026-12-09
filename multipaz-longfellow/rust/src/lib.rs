// Copyright 2026 The Multipaz Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#[cfg(not(target_arch = "wasm32"))]
use std::ffi::CStr;
use std::ffi::c_char;
#[cfg(not(target_arch = "wasm32"))]
use std::panic::{catch_unwind, AssertUnwindSafe};
#[cfg(not(target_arch = "wasm32"))]
use std::slice;

use mdoc_zk_runtime::{
    RequestedAttribute, ZkSpecStruct, CURRENT_VERSION, CURRENT_ZK_SPECS, ZK_SPECS,
};
#[cfg(not(target_arch = "wasm32"))]
use mdoc_zk_runtime::{MdocProverErrorCode, MdocVerifierErrorCode};

#[cfg(target_arch = "wasm32")]
mod wasm;

pub(crate) const MIN_MDOC_PROOF_BYTES: usize = 160;
pub(crate) const MAX_MDOC_PROOF_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_NAMESPACE_BYTES: usize = 64;
pub(crate) const MAX_ATTR_ID_BYTES: usize = 32;
pub(crate) const MAX_ATTR_CBOR_VALUE_BYTES: usize = 64;

pub(crate) fn cbor_tstr_encoded_len(payload_len: usize) -> usize {
    if payload_len <= 23 {
        1 + payload_len
    } else if payload_len <= 255 {
        2 + payload_len
    } else {
        3 + payload_len
    }
}

pub(crate) fn validate_and_build_attribute(
    namespace_id: &[u8],
    id: &[u8],
    cbor_value: &[u8],
    spec_version: usize,
) -> Option<RequestedAttribute> {
    if namespace_id.is_empty()
        || namespace_id.len() > MAX_NAMESPACE_BYTES
        || id.is_empty()
        || id.len() > MAX_ATTR_ID_BYTES
        || cbor_value.is_empty()
        || cbor_value.len() > MAX_ATTR_CBOR_VALUE_BYTES
    {
        return None;
    }
    let cbor_id_len = cbor_tstr_encoded_len(id.len());
    if spec_version == 7 && cbor_id_len > 32 {
        return None;
    }
    if spec_version < 7 && cbor_id_len + 13 + cbor_value.len() > 96 {
        return None;
    }
    Some(RequestedAttribute {
        namespace_id: namespace_id.to_vec(),
        id: id.to_vec(),
        cbor_value: cbor_value.to_vec(),
    })
}

pub(crate) fn find_zk_spec(
    hash_str: &str,
    version: usize,
    num_attributes: usize,
) -> Option<ZkSpecStruct> {
    if !hash_str.is_empty() {
        if let Some(spec) = ZK_SPECS
            .iter()
            .find(|s| s.combined_hash_hex().eq_ignore_ascii_case(hash_str))
        {
            return Some(*spec);
        }
        if let Some(spec) = CURRENT_ZK_SPECS
            .iter()
            .find(|s| s.combined_hash_hex().eq_ignore_ascii_case(hash_str))
        {
            return Some(*spec);
        }
    }

    if version != 0 && num_attributes != 0 {
        if let Some(spec) = ZK_SPECS
            .iter()
            .find(|s| s.version == version && s.num_attributes == num_attributes)
        {
            return Some(*spec);
        }
        if version == CURRENT_VERSION {
            if let Some(spec) = CURRENT_ZK_SPECS
                .iter()
                .find(|s| s.num_attributes == num_attributes)
            {
                return Some(*spec);
            }
        }
    }
    None
}

pub(crate) fn find_spec_entry_by_attributes(
    num_attributes: usize,
    version: usize,
) -> Option<&'static ZkSpecStruct> {
    if version == 0 {
        ZK_SPECS
            .iter()
            .filter(|s| s.num_attributes == num_attributes)
            .max_by_key(|s| s.version)
    } else {
        ZK_SPECS
            .iter()
            .find(|s| s.num_attributes == num_attributes && s.version == version)
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn bounded_cstr_from_array(buf: &[c_char]) -> &str {
    let bytes: &[u8] = unsafe { slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len()) };
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..len]).unwrap_or("")
}

#[cfg(not(target_arch = "wasm32"))]
fn extract_requested_attributes(
    c_attrs: &[RequestedAttributeC],
    spec_version: usize,
) -> Option<Vec<RequestedAttribute>> {
    let mut rust_attrs = Vec::with_capacity(c_attrs.len());
    for a in c_attrs {
        if a.namespace_len > a.namespace_id.len()
            || a.id_len > a.id.len()
            || a.cbor_value_len > a.cbor_value.len()
        {
            return None;
        }
        rust_attrs.push(validate_and_build_attribute(
            &a.namespace_id[..a.namespace_len],
            &a.id[..a.id_len],
            &a.cbor_value[..a.cbor_value_len],
            spec_version,
        )?);
    }
    Some(rust_attrs)
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RequestedAttributeC {
    pub namespace_id: [u8; 64],
    pub id: [u8; 32],
    pub cbor_value: [u8; 64],
    pub namespace_len: usize,
    pub id_len: usize,
    pub cbor_value_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ZkSpecStructC {
    pub system: *const c_char,
    pub circuit_hash: [c_char; 65],
    pub num_attributes: usize,
    pub version: usize,
    pub block_enc_hash: usize,
    pub block_enc_sig: usize,
}

#[repr(i32)]
pub enum CircuitGenerationErrorCode {
    Success = 0,
    NullInput = 1,
    ZlibFailure = 2,
    GeneralFailure = 3,
    InvalidZkSpecVersion = 4,
}

#[cfg(not(target_arch = "wasm32"))]
fn find_spec_from_c(zk_spec_c: *const ZkSpecStructC) -> Option<ZkSpecStruct> {
    if zk_spec_c.is_null() {
        return None;
    }
    unsafe {
        let c_spec = &*zk_spec_c;
        let hash_str = bounded_cstr_from_array(&c_spec.circuit_hash);
        find_zk_spec(hash_str, c_spec.version, c_spec.num_attributes)
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn run_mdoc_prover(
    bcp: *const u8,
    bcsz: usize,
    mdoc: *const u8,
    mdoc_len: usize,
    pkx: *const c_char,
    pky: *const c_char,
    transcript: *const u8,
    tr_len: usize,
    attrs: *const RequestedAttributeC,
    attrs_len: usize,
    now: *const c_char,
    prf: *mut *mut u8,
    proof_len: *mut usize,
    doc_type: *const c_char,
    zk_spec: *const ZkSpecStructC,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if bcp.is_null() || mdoc.is_null() || pkx.is_null() || pky.is_null()
            || transcript.is_null() || attrs.is_null() || now.is_null()
            || prf.is_null() || proof_len.is_null() || doc_type.is_null() || zk_spec.is_null() {
            return MdocProverErrorCode::NullInput as i32;
        }
        if bcsz == 0 || mdoc_len == 0 || tr_len == 0 || attrs_len == 0 {
            return MdocProverErrorCode::InvalidInput as i32;
        }

        let spec = match find_spec_from_c(zk_spec) {
            Some(s) => s,
            None => return MdocProverErrorCode::InvalidZkSpecVersion as i32,
        };
        if attrs_len != spec.num_attributes {
            return MdocProverErrorCode::InvalidInput as i32;
        }

        let pkx_str = match CStr::from_ptr(pkx).to_str() {
            Ok(s) if !s.is_empty() => s,
            _ => return MdocProverErrorCode::InvalidInput as i32,
        };
        let pky_str = match CStr::from_ptr(pky).to_str() {
            Ok(s) if !s.is_empty() => s,
            _ => return MdocProverErrorCode::InvalidInput as i32,
        };
        let now_str = match CStr::from_ptr(now).to_str() {
            Ok(s) if s.len() == 20 && s.is_ascii() => s,
            _ => return MdocProverErrorCode::InvalidInput as i32,
        };
        let doc_type_str = match CStr::from_ptr(doc_type).to_str() {
            Ok(s) if !s.is_empty() => s,
            _ => return MdocProverErrorCode::InvalidInput as i32,
        };

        let circuit_slice = slice::from_raw_parts(bcp, bcsz);
        let mdoc_slice = slice::from_raw_parts(mdoc, mdoc_len);
        let transcript_slice = slice::from_raw_parts(transcript, tr_len);
        let c_attrs = slice::from_raw_parts(attrs, attrs_len);

        let rust_attrs = match extract_requested_attributes(c_attrs, spec.version) {
            Some(v) => v,
            None => return MdocProverErrorCode::AttributeTooLong as i32,
        };

        match mdoc_zk_runtime::run_mdoc_prover(
            &spec,
            circuit_slice,
            mdoc_slice,
            pkx_str,
            pky_str,
            transcript_slice,
            &rust_attrs,
            now_str,
            doc_type_str,
        ) {
            Ok(proof_vec) => {
                let len = proof_vec.len();
                if len == 0 {
                    return MdocProverErrorCode::GeneralFailure as i32;
                }
                let dest = libc::malloc(len) as *mut u8;
                if dest.is_null() {
                    return MdocProverErrorCode::MemoryAllocationFailure as i32;
                }
                std::ptr::copy_nonoverlapping(proof_vec.as_ptr(), dest, len);
                *prf = dest;
                *proof_len = len;
                MdocProverErrorCode::Success as i32
            }
            Err(err) => err as i32,
        }
    })).unwrap_or(MdocProverErrorCode::GeneralFailure as i32)
}

#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn run_mdoc_verifier(
    bcp: *const u8,
    bcsz: usize,
    pkx: *const c_char,
    pky: *const c_char,
    transcript: *const u8,
    tr_len: usize,
    attrs: *const RequestedAttributeC,
    attrs_len: usize,
    now: *const c_char,
    zkproof: *const u8,
    proof_len: usize,
    doc_type: *const c_char,
    zk_spec: *const ZkSpecStructC,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if bcp.is_null() || pkx.is_null() || pky.is_null()
            || transcript.is_null() || attrs.is_null() || now.is_null()
            || zkproof.is_null() || doc_type.is_null() || zk_spec.is_null() {
            return MdocVerifierErrorCode::NullInput as i32;
        }
        if bcsz == 0 || tr_len == 0 || attrs_len == 0 {
            return MdocVerifierErrorCode::InvalidInput as i32;
        }
        if proof_len < MIN_MDOC_PROOF_BYTES || proof_len > MAX_MDOC_PROOF_BYTES {
            return MdocVerifierErrorCode::ProofTooSmall as i32;
        }

        let spec = match find_spec_from_c(zk_spec) {
            Some(s) => s,
            None => return MdocVerifierErrorCode::InvalidZkSpecVersion as i32,
        };
        if attrs_len != spec.num_attributes {
            return MdocVerifierErrorCode::AttributeNumberMismatch as i32;
        }

        let pkx_str = match CStr::from_ptr(pkx).to_str() {
            Ok(s) if !s.is_empty() => s,
            _ => return MdocVerifierErrorCode::InvalidInput as i32,
        };
        let pky_str = match CStr::from_ptr(pky).to_str() {
            Ok(s) if !s.is_empty() => s,
            _ => return MdocVerifierErrorCode::InvalidInput as i32,
        };
        let now_str = match CStr::from_ptr(now).to_str() {
            Ok(s) if s.len() == 20 && s.is_ascii() => s,
            _ => return MdocVerifierErrorCode::InvalidInput as i32,
        };
        let doc_type_str = match CStr::from_ptr(doc_type).to_str() {
            Ok(s) if !s.is_empty() => s,
            _ => return MdocVerifierErrorCode::InvalidInput as i32,
        };

        let circuit_slice = slice::from_raw_parts(bcp, bcsz);
        let transcript_slice = slice::from_raw_parts(transcript, tr_len);
        let proof_slice = slice::from_raw_parts(zkproof, proof_len);
        let c_attrs = slice::from_raw_parts(attrs, attrs_len);

        let rust_attrs = match extract_requested_attributes(c_attrs, spec.version) {
            Some(v) => v,
            None => return MdocVerifierErrorCode::InvalidInput as i32,
        };

        match mdoc_zk_runtime::run_mdoc_verifier(
            &spec,
            circuit_slice,
            pkx_str,
            pky_str,
            transcript_slice,
            &rust_attrs,
            now_str,
            doc_type_str,
            proof_slice,
        ) {
            Ok(()) => MdocVerifierErrorCode::Success as i32,
            Err(err) => err as i32,
        }
    })).unwrap_or(MdocVerifierErrorCode::GeneralFailure as i32)
}

#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn generate_circuit(
    zk_spec: *const ZkSpecStructC,
    cb: *mut *mut u8,
    clen: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if zk_spec.is_null() || cb.is_null() || clen.is_null() {
            return CircuitGenerationErrorCode::NullInput as i32;
        }

        let c_spec = &*zk_spec;
        let version = c_spec.version;
        let num_attributes = c_spec.num_attributes;

        match mdoc_zk_runtime::materialize(version, num_attributes) {
            Ok(provided) => {
                let len = provided.compressed.len();
                if len == 0 {
                    return CircuitGenerationErrorCode::GeneralFailure as i32;
                }
                let dest = libc::malloc(len) as *mut u8;
                if dest.is_null() {
                    return CircuitGenerationErrorCode::GeneralFailure as i32;
                }
                std::ptr::copy_nonoverlapping(provided.compressed.as_ptr(), dest, len);
                *cb = dest;
                *clen = len;
                CircuitGenerationErrorCode::Success as i32
            }
            Err(_) => CircuitGenerationErrorCode::InvalidZkSpecVersion as i32,
        }
    })).unwrap_or(CircuitGenerationErrorCode::GeneralFailure as i32)
}

#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn free_mdoc_proof(prf: *mut u8, _len: usize) {
    if !prf.is_null() {
        libc::free(prf as *mut libc::c_void);
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn free_circuit_bytes(cb: *mut u8, _len: usize) {
    if !cb.is_null() {
        libc::free(cb as *mut libc::c_void);
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn find_zk_spec_by_attributes(
    num_attributes: usize,
    version: usize,
    out: *mut ZkSpecStructC,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out.is_null() {
            return -1;
        }

        let spec_opt = find_spec_entry_by_attributes(num_attributes, version);

        if let Some(spec) = spec_opt {
            let hex = spec.combined_hash_hex();
            let mut hash_arr = [0 as c_char; 65];
            for (i, b) in hex.bytes().enumerate().take(64) {
                hash_arr[i] = b as c_char;
            }

            // Static system string
            static SYSTEM_STR: &[u8] = b"longfellow-libzk-v1\0";

            *out = ZkSpecStructC {
                system: SYSTEM_STR.as_ptr() as *const c_char,
                circuit_hash: hash_arr,
                num_attributes: spec.num_attributes,
                version: spec.version,
                block_enc_hash: spec.ligero_hash.block_enc,
                block_enc_sig: spec.ligero_sig.block_enc,
            };
            0
        } else {
            -1
        }
    })).unwrap_or(-1)
}
