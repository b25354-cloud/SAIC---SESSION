//! transaction_nft_applet — NFT minting with Weilliptic runtime wrapper.
// ── Allocator symbols required by Weilliptic host ──────────────
#![no_std]
extern crate alloc;
use alloc::{vec, vec::Vec};

static mut _ARENA: [u8; 4 * 1024 * 1024] = [0u8; 4 * 1024 * 1024];
static mut _OFFSET: usize = 0;

unsafe fn _bump(size: usize) -> u32 {
    let align  = 8usize;
    let offset = (_OFFSET + align - 1) & !(align - 1);
    if offset + size > 4 * 1024 * 1024 { return 0; }
    _OFFSET = offset + size;
    _ARENA.as_ptr().add(offset) as u32
}

#[no_mangle]
pub unsafe extern "C" fn __new(size: u32) -> u32 { _bump(size as usize) }

#[no_mangle]
pub unsafe extern "C" fn __free(_ptr: u32) {}

#[no_mangle]
pub unsafe extern "C" fn __applet_alloc(size: u32) -> u32 { _bump(size as usize) }


use acp_shared::{
    deserialize, nft_key, serialize, sha256,
    AcpError, Address, AppletEvent, Hash, TransactionNft, WadkRuntime,
    wadk_runtime::{
        encode_error, encode_method_kind_data, encode_ok,
        HostRuntime, MethodDesc, KIND_MUTATE, KIND_QUERY,
        read_input, write_output,
    },
};
use borsh::{BorshDeserialize, BorshSerialize};

// ═══════════════════════════════════════════════════════════════════
// ── EXISTING BUSINESS LOGIC (unchanged) ────────────────────────────
// ═══════════════════════════════════════════════════════════════════

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct MintTransactionNftParams {
    pub buyer:            Address,
    pub seller:           Address,
    pub listing_id:       Hash,
    pub transaction_hash: Hash,
    pub delivery_proof:   Hash,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct GetNftParams {
    pub nft_id: Hash,
}

pub struct TransactionNftApplet;

impl TransactionNftApplet {
    pub fn mint_transaction_nft<R: WadkRuntime>(
        rt: &mut R,
        params: MintTransactionNftParams,
    ) -> Result<Hash, AcpError> {
        let ctx = rt.context().clone();

        let mut seed = Vec::with_capacity(32 * 4);
        seed.extend_from_slice(&params.buyer);
        seed.extend_from_slice(&params.seller);
        seed.extend_from_slice(&params.listing_id);
        seed.extend_from_slice(&params.transaction_hash);
        let nft_id = sha256(&seed);

        if rt.storage_get(&nft_key(&nft_id)).is_some() {
            return Ok(nft_id);
        }

        let nft = TransactionNft {
            nft_id,
            buyer:            params.buyer,
            seller:           params.seller,
            listing_id:       params.listing_id,
            transaction_hash: params.transaction_hash,
            delivery_proof:   params.delivery_proof,
            minted_at:        ctx.timestamp,
        };

        rt.storage_set(&nft_key(&nft_id), &serialize(&nft)?);
        rt.emit_event(AppletEvent {
            topic: "nft_minted".into(),
            data:  serialize(&nft)?,
        });
        Ok(nft_id)
    }

    pub fn get_nft<R: WadkRuntime>(
        rt: &R,
        params: GetNftParams,
    ) -> Result<TransactionNft, AcpError> {
        let bytes = rt.storage_get(&nft_key(&params.nft_id)).ok_or(AcpError::NotFound)?;
        deserialize(&bytes)
    }
}

// ═══════════════════════════════════════════════════════════════════
// ── WEILLIPTIC RUNTIME WRAPPER ─────────────────────────────────────
// ═══════════════════════════════════════════════════════════════════

static METHODS: &[MethodDesc] = &[
    MethodDesc { kind: KIND_MUTATE, name: "mint_transaction_nft" },
    MethodDesc { kind: KIND_QUERY,  name: "get_nft"              },
];

#[no_mangle]
pub unsafe extern "C" fn init() {}

#[no_mangle]
pub unsafe extern "C" fn method_kind_data() -> u64 {
    write_output(&encode_method_kind_data(METHODS))
}

#[no_mangle]
pub unsafe extern "C" fn mint_transaction_nft(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: MintTransactionNftParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match TransactionNftApplet::mint_transaction_nft(&mut rt, params) {
        Ok(hash) => encode_ok(&hash),
        Err(e)   => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn get_nft(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: GetNftParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let rt = HostRuntime::from_host();
    let encoded = match TransactionNftApplet::get_nft(&rt, params) {
        Ok(nft) => match serialize(&nft) {
            Ok(b)  => encode_ok(&b),
            Err(e) => encode_error(e),
        },
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}