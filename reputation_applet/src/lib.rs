//! reputation_applet — reputation scoring with Weilliptic runtime wrapper.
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
    compute_reputation_delta, deserialize, reputation_key, serialize,
    AcpError, Address, AppletEvent, ReputationRecord, WadkRuntime,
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
pub struct UpdateReputationParams {
    pub buyer:          Address,
    pub seller:         Address,
    pub delivery_score: i64,
    pub time_penalty:   i64,
    pub disputes_filed: i64,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct GetReputationParams {
    pub address: Address,
}

pub struct ReputationApplet;

impl ReputationApplet {
    pub fn update_reputation<R: WadkRuntime>(
        rt: &mut R,
        params: UpdateReputationParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();

        let delta = compute_reputation_delta(
            params.delivery_score,
            params.time_penalty,
            params.disputes_filed,
        );

        let mut buyer_rec = Self::load_or_default(&params.buyer, ctx.timestamp);
        buyer_rec.score_milliunits   += delta;
        buyer_rec.transactions_total += 1;
        buyer_rec.disputes_filed     += if params.disputes_filed > 0 { 1 } else { 0 };
        buyer_rec.last_updated        = ctx.timestamp;
        rt.storage_set(&reputation_key(&params.buyer), &serialize(&buyer_rec)?);

        let mut seller_rec = Self::load_or_default(&params.seller, ctx.timestamp);
        seller_rec.score_milliunits   += delta;
        seller_rec.transactions_total += 1;
        seller_rec.disputes_filed     += if params.disputes_filed > 0 { 1 } else { 0 };
        seller_rec.last_updated        = ctx.timestamp;
        rt.storage_set(&reputation_key(&params.seller), &serialize(&seller_rec)?);

        rt.emit_event(AppletEvent {
            topic: "reputation_updated".into(),
            data:  serialize(&buyer_rec)?,
        });
        rt.emit_event(AppletEvent {
            topic: "reputation_updated".into(),
            data:  serialize(&seller_rec)?,
        });

        Ok(())
    }

    pub fn get_reputation<R: WadkRuntime>(
        rt: &R,
        params: GetReputationParams,
    ) -> Result<ReputationRecord, AcpError> {
        match rt.storage_get(&reputation_key(&params.address)) {
            Some(bytes) => deserialize(&bytes),
            None => Ok(ReputationRecord {
                address:            params.address,
                score_milliunits:   0,
                transactions_total: 0,
                disputes_filed:     0,
                last_updated:       0,
            }),
        }
    }

    fn load_or_default(address: &Address, now: u64) -> ReputationRecord {
        ReputationRecord {
            address:            *address,
            score_milliunits:   0,
            transactions_total: 0,
            disputes_filed:     0,
            last_updated:       now,
        }
    }
}

// ═══════════════════════════════════════════════════════════════════
// ── WEILLIPTIC RUNTIME WRAPPER ─────────────────────────────────────
// ═══════════════════════════════════════════════════════════════════

static METHODS: &[MethodDesc] = &[
    MethodDesc { kind: KIND_MUTATE, name: "update_reputation" },
    MethodDesc { kind: KIND_QUERY,  name: "get_reputation"    },
];

#[no_mangle]
pub unsafe extern "C" fn init() {}

#[no_mangle]
pub unsafe extern "C" fn method_kind_data() -> u64 {
    write_output(&encode_method_kind_data(METHODS))
}

#[no_mangle]
pub unsafe extern "C" fn update_reputation(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: UpdateReputationParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match ReputationApplet::update_reputation(&mut rt, params) {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn get_reputation(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: GetReputationParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let rt = HostRuntime::from_host();
    let encoded = match ReputationApplet::get_reputation(&rt, params) {
        Ok(rec) => match serialize(&rec) {
            Ok(b)  => encode_ok(&b),
            Err(e) => encode_error(e),
        },
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}