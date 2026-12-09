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

use std::alloc::{alloc, dealloc, Layout};
use std::slice;

use mdoc_zk_runtime::{MdocProverErrorCode, MdocVerifierErrorCode, RequestedAttribute};

use crate::{
    find_spec_entry_by_attributes, find_zk_spec, validate_and_build_attribute, MAX_MDOC_PROOF_BYTES,
    MIN_MDOC_PROOF_BYTES,
};

#[link(wasm_import_module = "env")]
extern "C" {
    fn longfellow_getrandom(ptr: *mut u8, len: usize) -> i32;
}

#[no_mangle]
pub unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    if len == 0 {
        return Ok(());
    }
    if dest.is_null() {
        return Err(getrandom::Error::UNSUPPORTED);
    }
    if longfellow_getrandom(dest, len) == 0 {
        Ok(())
    } else {
        Err(getrandom::Error::UNEXPECTED)
    }
}

#[no_mangle]
pub extern "C" fn wasm_alloc(size: usize) -> *mut u8 {
    if size == 0 || size > isize::MAX as usize {
        return std::ptr::null_mut();
    }
    let layout = match Layout::from_size_align(size, 8) {
        Ok(l) => l,
        Err(_) => return std::ptr::null_mut(),
    };
    unsafe { alloc(layout) }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_dealloc(ptr: *mut u8, size: usize) {
    if ptr.is_null() || size == 0 || size > isize::MAX as usize {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(size, 8) {
        dealloc(ptr, layout);
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn read_u32(&mut self) -> Option<u32> {
        if self.buf.len() < 4 {
            return None;
        }
        let (head, tail) = self.buf.split_at(4);
        self.buf = tail;
        Some(u32::from_le_bytes(head.try_into().ok()?))
    }

    fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u32()? as usize;
        if self.buf.len() < len {
            return None;
        }
        let (head, tail) = self.buf.split_at(len);
        self.buf = tail;
        Some(head)
    }

    fn read_str(&mut self) -> Option<&'a str> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes).ok()
    }
}

fn read_raw_attributes<'a>(
    cursor: &mut Cursor<'a>,
    attrs_count: usize,
) -> Option<Vec<(&'a [u8], &'a [u8], &'a [u8])>> {
    // Upper bound guards against malicious huge attrs_count before allocating Vec.
    if attrs_count > 64 {
        return None;
    }
    let mut raw_attrs = Vec::with_capacity(attrs_count);
    for _ in 0..attrs_count {
        let ns = cursor.read_bytes()?;
        let id = cursor.read_bytes()?;
        let val = cursor.read_bytes()?;
        raw_attrs.push((ns, id, val));
    }
    if !cursor.is_empty() {
        return None;
    }
    Some(raw_attrs)
}

fn validate_attributes(
    raw_attrs: &[(&[u8], &[u8], &[u8])],
    spec_version: usize,
) -> Option<Vec<RequestedAttribute>> {
    let mut rust_attrs = Vec::with_capacity(raw_attrs.len());
    for &(ns, id, val) in raw_attrs {
        rust_attrs.push(validate_and_build_attribute(ns, id, val, spec_version)?);
    }
    Some(rust_attrs)
}

fn write_out_meta(out_meta_ptr: *mut u8, ptr: *const u8, len: usize) -> bool {
    if out_meta_ptr.is_null() {
        return false;
    }
    let len_u32 = match u32::try_from(len) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let ptr_u32 = match u32::try_from(ptr as usize) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let out_slice = unsafe { slice::from_raw_parts_mut(out_meta_ptr, 8) };
    out_slice[..4].copy_from_slice(&ptr_u32.to_le_bytes());
    out_slice[4..8].copy_from_slice(&len_u32.to_le_bytes());
    true
}

fn alloc_and_write_bytes(data: &[u8], out_meta_ptr: *mut u8) -> bool {
    if data.is_empty() || data.len() > u32::MAX as usize {
        return false;
    }
    let dest = wasm_alloc(data.len());
    if dest.is_null() {
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), dest, data.len());
    }
    if !write_out_meta(out_meta_ptr, dest, data.len()) {
        unsafe {
            wasm_dealloc(dest, data.len());
        }
        return false;
    }
    true
}

#[no_mangle]
pub unsafe extern "C" fn wasm_run_mdoc_verifier(req_ptr: *const u8, req_len: usize) -> i32 {
    if req_ptr.is_null() {
        return MdocVerifierErrorCode::NullInput as i32;
    }
    if req_len == 0 || req_len > isize::MAX as usize {
        return MdocVerifierErrorCode::InvalidInput as i32;
    }

    let req = slice::from_raw_parts(req_ptr, req_len);
    let mut cursor = Cursor::new(req);

    let (
        circuit,
        pkx,
        pky,
        transcript,
        now,
        doc_type,
        proof,
        circuit_hash,
        version,
        num_attributes,
        _block_enc_hash,
        _block_enc_sig,
        attrs_count,
    ) = match (|| {
        Some((
            cursor.read_bytes()?,
            cursor.read_str()?,
            cursor.read_str()?,
            cursor.read_bytes()?,
            cursor.read_str()?,
            cursor.read_str()?,
            cursor.read_bytes()?,
            cursor.read_str()?,
            cursor.read_u32()? as usize,
            cursor.read_u32()? as usize,
            cursor.read_u32()?,
            cursor.read_u32()?,
            cursor.read_u32()? as usize,
        ))
    })() {
        Some(v) => v,
        None => return MdocVerifierErrorCode::InvalidInput as i32,
    };

    if circuit.is_empty() || transcript.is_empty() || attrs_count == 0 {
        return MdocVerifierErrorCode::InvalidInput as i32;
    }
    if proof.len() < MIN_MDOC_PROOF_BYTES || proof.len() > MAX_MDOC_PROOF_BYTES {
        return MdocVerifierErrorCode::ProofTooSmall as i32;
    }

    let spec = match find_zk_spec(circuit_hash, version, num_attributes) {
        Some(s) => s,
        None => return MdocVerifierErrorCode::InvalidZkSpecVersion as i32,
    };
    if attrs_count != spec.num_attributes {
        return MdocVerifierErrorCode::AttributeNumberMismatch as i32;
    }
    if pkx.is_empty()
        || pky.is_empty()
        || now.len() != 20
        || !now.is_ascii()
        || doc_type.is_empty()
    {
        return MdocVerifierErrorCode::InvalidInput as i32;
    }

    let raw_attrs = match read_raw_attributes(&mut cursor, attrs_count) {
        Some(v) => v,
        None => return MdocVerifierErrorCode::InvalidInput as i32,
    };
    let rust_attrs = match validate_attributes(&raw_attrs, spec.version) {
        Some(v) => v,
        None => return MdocVerifierErrorCode::InvalidInput as i32,
    };

    match mdoc_zk_runtime::run_mdoc_verifier(
        &spec,
        circuit,
        pkx,
        pky,
        transcript,
        &rust_attrs,
        now,
        doc_type,
        proof,
    ) {
        Ok(()) => MdocVerifierErrorCode::Success as i32,
        Err(err) => err as i32,
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_run_mdoc_prover(
    req_ptr: *const u8,
    req_len: usize,
    out_meta_ptr: *mut u8,
) -> i32 {
    if req_ptr.is_null() || out_meta_ptr.is_null() {
        return MdocProverErrorCode::NullInput as i32;
    }
    if req_len == 0 || req_len > isize::MAX as usize {
        return MdocProverErrorCode::InvalidInput as i32;
    }

    let req = slice::from_raw_parts(req_ptr, req_len);
    let mut cursor = Cursor::new(req);

    let (
        circuit,
        mdoc,
        pkx,
        pky,
        transcript,
        now,
        doc_type,
        circuit_hash,
        version,
        num_attributes,
        _block_enc_hash,
        _block_enc_sig,
        attrs_count,
    ) = match (|| {
        Some((
            cursor.read_bytes()?,
            cursor.read_bytes()?,
            cursor.read_str()?,
            cursor.read_str()?,
            cursor.read_bytes()?,
            cursor.read_str()?,
            cursor.read_str()?,
            cursor.read_str()?,
            cursor.read_u32()? as usize,
            cursor.read_u32()? as usize,
            cursor.read_u32()?,
            cursor.read_u32()?,
            cursor.read_u32()? as usize,
        ))
    })() {
        Some(v) => v,
        None => return MdocProverErrorCode::InvalidInput as i32,
    };

    if circuit.is_empty() || mdoc.is_empty() || transcript.is_empty() || attrs_count == 0 {
        return MdocProverErrorCode::InvalidInput as i32;
    }

    let spec = match find_zk_spec(circuit_hash, version, num_attributes) {
        Some(s) => s,
        None => return MdocProverErrorCode::InvalidZkSpecVersion as i32,
    };
    if attrs_count != spec.num_attributes {
        return MdocProverErrorCode::InvalidInput as i32;
    }
    if pkx.is_empty()
        || pky.is_empty()
        || now.len() != 20
        || !now.is_ascii()
        || doc_type.is_empty()
    {
        return MdocProverErrorCode::InvalidInput as i32;
    }

    let raw_attrs = match read_raw_attributes(&mut cursor, attrs_count) {
        Some(v) => v,
        None => return MdocProverErrorCode::InvalidInput as i32,
    };

    let rust_attrs = match validate_attributes(&raw_attrs, spec.version) {
        Some(v) => v,
        None => return MdocProverErrorCode::AttributeTooLong as i32,
    };

    match mdoc_zk_runtime::run_mdoc_prover(
        &spec,
        circuit,
        mdoc,
        pkx,
        pky,
        transcript,
        &rust_attrs,
        now,
        doc_type,
    ) {
        Ok(proof_vec) => {
            if proof_vec.is_empty() || proof_vec.len() > u32::MAX as usize {
                return MdocProverErrorCode::GeneralFailure as i32;
            }
            if !alloc_and_write_bytes(&proof_vec, out_meta_ptr) {
                return MdocProverErrorCode::MemoryAllocationFailure as i32;
            }
            MdocProverErrorCode::Success as i32
        }
        Err(err) => err as i32,
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_find_zk_spec_by_attributes(
    num_attributes: usize,
    version: usize,
    out_meta_ptr: *mut u8,
) -> i32 {
    if out_meta_ptr.is_null() {
        return -1;
    }
    let spec = match find_spec_entry_by_attributes(num_attributes, version) {
        Some(s) => s,
        None => return -1,
    };

    let sys_bytes = spec.system.as_bytes();
    let hash_hex = spec.combined_hash_hex();
    let hash_bytes = hash_hex.as_bytes();

    let (Ok(sys_len), Ok(hash_len), Ok(num_attr_u32), Ok(ver_u32), Ok(enc_hash_u32), Ok(enc_sig_u32)) = (
        u32::try_from(sys_bytes.len()),
        u32::try_from(hash_bytes.len()),
        u32::try_from(spec.num_attributes),
        u32::try_from(spec.version),
        u32::try_from(spec.ligero_hash.block_enc),
        u32::try_from(spec.ligero_sig.block_enc),
    ) else {
        return -1;
    };

    let mut out = Vec::with_capacity(8 + sys_bytes.len() + hash_bytes.len() + 16);
    out.extend_from_slice(&sys_len.to_le_bytes());
    out.extend_from_slice(sys_bytes);
    out.extend_from_slice(&hash_len.to_le_bytes());
    out.extend_from_slice(hash_bytes);
    out.extend_from_slice(&num_attr_u32.to_le_bytes());
    out.extend_from_slice(&ver_u32.to_le_bytes());
    out.extend_from_slice(&enc_hash_u32.to_le_bytes());
    out.extend_from_slice(&enc_sig_u32.to_le_bytes());

    if alloc_and_write_bytes(&out, out_meta_ptr) {
        0
    } else {
        -1
    }
}
