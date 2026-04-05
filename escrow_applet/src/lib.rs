//! escrow_applet — WUSD escrow lifecycle with Weilliptic runtime wrapper.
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
    deserialize, escrow_key, serialize, sha256_cat,
    AcpError, Address, AppletEvent, EscrowRecord, EscrowStatus,
    Hash, WadkRuntime,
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
pub struct CreateEscrowParams {
    pub listing_id:  Hash,
    pub offer_id:    Hash,
    pub buyer:       Address,
    pub seller:      Address,
    pub amount_wusd: u64,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct LockFundsParams {
    pub escrow_id: Hash,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct ConfirmShipmentParams {
    pub escrow_id:      Hash,
    pub shipment_proof: Hash,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct ConfirmDeliveryParams {
    pub escrow_id:     Hash,
    pub delivery_proof: Hash,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct ReleaseFundsParams {
    pub escrow_id:            Hash,
    pub reputation_applet_id: Address,
    pub nft_applet_id:        Address,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct RefundBuyerParams {
    pub escrow_id: Hash,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct FreezeEscrowParams {
    pub escrow_id: Hash,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct ResolveDisputeParams {
    pub escrow_id:  Hash,
    pub pay_seller: bool,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
struct ReputationUpdateCall {
    buyer:          Address,
    seller:         Address,
    delivery_score: i64,
    time_penalty:   i64,
    disputes_filed: i64,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
struct MintNftCall {
    buyer:            Address,
    seller:           Address,
    listing_id:       Hash,
    transaction_hash: Hash,
    delivery_proof:   Hash,
}

pub struct EscrowApplet;

impl EscrowApplet {
    pub fn create_escrow<R: WadkRuntime>(
        rt: &mut R,
        params: CreateEscrowParams,
    ) -> Result<Hash, AcpError> {
        let escrow_id = sha256_cat(&params.listing_id, &params.offer_id);

        if rt.storage_get(&escrow_key(&escrow_id)).is_some() {
            return Err(AcpError::AlreadyExists);
        }

        let ctx = rt.context().clone();
        let record = EscrowRecord {
            escrow_id,
            listing_id:     params.listing_id,
            offer_id:       params.offer_id,
            buyer:          params.buyer,
            seller:         params.seller,
            amount_wusd:    params.amount_wusd,
            status:         EscrowStatus::Initiated,
            created_at:     ctx.timestamp,
            updated_at:     ctx.timestamp,
            shipment_proof: None,
            delivery_proof: None,
        };

        rt.storage_set(&escrow_key(&escrow_id), &serialize(&record)?);
        rt.emit_event(AppletEvent {
            topic: "escrow_created".into(),
            data:  serialize(&record)?,
        });
        Ok(escrow_id)
    }

    pub fn lock_funds<R: WadkRuntime>(
        rt: &mut R,
        params: LockFundsParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let mut record = Self::load(rt, &params.escrow_id)?;

        if record.buyer != ctx.caller {
            return Err(AcpError::Unauthorized);
        }
        Self::require_status(&record, EscrowStatus::Initiated)?;

        rt.token_transfer_from(
            &record.buyer,
            &ctx.self_address,
            record.amount_wusd,
        )?;

        record.status     = EscrowStatus::Locked;
        record.updated_at = ctx.timestamp;
        rt.storage_set(&escrow_key(&record.escrow_id), &serialize(&record)?);
        rt.emit_event(AppletEvent {
            topic: "escrow_locked".into(),
            data:  serialize(&record)?,
        });
        Ok(())
    }

    pub fn confirm_shipment<R: WadkRuntime>(
        rt: &mut R,
        params: ConfirmShipmentParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let mut record = Self::load(rt, &params.escrow_id)?;

        if record.seller != ctx.caller {
            return Err(AcpError::Unauthorized);
        }
        Self::require_status(&record, EscrowStatus::Locked)?;

        record.status         = EscrowStatus::Shipped;
        record.shipment_proof = Some(params.shipment_proof);
        record.updated_at     = ctx.timestamp;
        rt.storage_set(&escrow_key(&record.escrow_id), &serialize(&record)?);
        rt.emit_event(AppletEvent {
            topic: "shipment_confirmed".into(),
            data:  serialize(&record)?,
        });
        Ok(())
    }

    pub fn confirm_delivery<R: WadkRuntime>(
        rt: &mut R,
        params: ConfirmDeliveryParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let mut record = Self::load(rt, &params.escrow_id)?;

        if record.buyer != ctx.caller {
            return Err(AcpError::Unauthorized);
        }
        Self::require_status(&record, EscrowStatus::Shipped)?;

        record.status         = EscrowStatus::Verified;
        record.delivery_proof = Some(params.delivery_proof);
        record.updated_at     = ctx.timestamp;
        rt.storage_set(&escrow_key(&record.escrow_id), &serialize(&record)?);
        rt.emit_event(AppletEvent {
            topic: "delivery_confirmed".into(),
            data:  serialize(&record)?,
        });
        Ok(())
    }

    pub fn release_funds<R: WadkRuntime>(
        rt: &mut R,
        params: ReleaseFundsParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let mut record = Self::load(rt, &params.escrow_id)?;

        if record.buyer != ctx.caller && ctx.self_address != ctx.caller {
            return Err(AcpError::Unauthorized);
        }
        Self::require_status(&record, EscrowStatus::Verified)?;

        rt.token_transfer(&ctx.self_address, &record.seller, record.amount_wusd)?;

        record.status     = EscrowStatus::Released;
        record.updated_at = ctx.timestamp;
        rt.storage_set(&escrow_key(&record.escrow_id), &serialize(&record)?);
        rt.emit_event(AppletEvent {
            topic: "funds_released".into(),
            data:  serialize(&record)?,
        });

        let rep_params = ReputationUpdateCall {
            buyer:          record.buyer,
            seller:         record.seller,
            delivery_score: 1000_i64,
            time_penalty:   0_i64,
            disputes_filed: 0_i64,
        };
        let _ = rt.call_applet(
            &params.reputation_applet_id,
            "update_reputation",
            &serialize(&rep_params)?,
        );

        let delivery_proof = record.delivery_proof.unwrap_or([0u8; 32]);
        let nft_params = MintNftCall {
            buyer:            record.buyer,
            seller:           record.seller,
            listing_id:       record.listing_id,
            transaction_hash: record.escrow_id,
            delivery_proof,
        };
        let _ = rt.call_applet(
            &params.nft_applet_id,
            "mint_transaction_nft",
            &serialize(&nft_params)?,
        );

        Ok(())
    }

    pub fn refund_buyer<R: WadkRuntime>(
        rt: &mut R,
        params: RefundBuyerParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let mut record = Self::load(rt, &params.escrow_id)?;

        if record.buyer != ctx.caller && record.seller != ctx.caller {
            return Err(AcpError::Unauthorized);
        }
        if record.status != EscrowStatus::Locked
            && record.status != EscrowStatus::Initiated
        {
            return Err(AcpError::InvalidTransition);
        }

        if record.status == EscrowStatus::Locked {
            rt.token_transfer(&ctx.self_address, &record.buyer, record.amount_wusd)?;
        }

        record.status     = EscrowStatus::Resolved;
        record.updated_at = ctx.timestamp;
        rt.storage_set(&escrow_key(&record.escrow_id), &serialize(&record)?);
        rt.emit_event(AppletEvent {
            topic: "buyer_refunded".into(),
            data:  serialize(&record)?,
        });
        Ok(())
    }

    pub fn freeze_escrow<R: WadkRuntime>(
        rt: &mut R,
        params: FreezeEscrowParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let mut record = Self::load(rt, &params.escrow_id)?;

        if record.status != EscrowStatus::Locked
            && record.status != EscrowStatus::Shipped
        {
            return Err(AcpError::InvalidTransition);
        }

        record.status     = EscrowStatus::Disputed;
        record.updated_at = ctx.timestamp;
        rt.storage_set(&escrow_key(&record.escrow_id), &serialize(&record)?);
        rt.emit_event(AppletEvent {
            topic: "escrow_frozen".into(),
            data:  serialize(&record)?,
        });
        Ok(())
    }

    pub fn resolve_dispute<R: WadkRuntime>(
        rt: &mut R,
        params: ResolveDisputeParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let mut record = Self::load(rt, &params.escrow_id)?;

        Self::require_status(&record, EscrowStatus::Disputed)?;

        if params.pay_seller {
            rt.token_transfer(&ctx.self_address, &record.seller, record.amount_wusd)?;
        } else {
            rt.token_transfer(&ctx.self_address, &record.buyer, record.amount_wusd)?;
        }

        record.status     = EscrowStatus::Resolved;
        record.updated_at = ctx.timestamp;
        rt.storage_set(&escrow_key(&record.escrow_id), &serialize(&record)?);
        rt.emit_event(AppletEvent {
            topic: "dispute_resolved_payment".into(),
            data:  serialize(&record)?,
        });
        Ok(())
    }

    fn load<R: WadkRuntime>(rt: &R, escrow_id: &Hash) -> Result<EscrowRecord, AcpError> {
        let bytes = rt.storage_get(&escrow_key(escrow_id)).ok_or(AcpError::NotFound)?;
        deserialize(&bytes)
    }

    fn require_status(record: &EscrowRecord, expected: EscrowStatus) -> Result<(), AcpError> {
        if record.status != expected {
            Err(AcpError::InvalidTransition)
        } else {
            Ok(())
        }
    }
}

// ═══════════════════════════════════════════════════════════════════
// ── WEILLIPTIC RUNTIME WRAPPER ─────────────────────────────────────
// ═══════════════════════════════════════════════════════════════════

static METHODS: &[MethodDesc] = &[
    MethodDesc { kind: KIND_MUTATE, name: "create_escrow"      },
    MethodDesc { kind: KIND_MUTATE, name: "lock_funds"         },
    MethodDesc { kind: KIND_MUTATE, name: "confirm_shipment"   },
    MethodDesc { kind: KIND_MUTATE, name: "confirm_delivery"   },
    MethodDesc { kind: KIND_MUTATE, name: "release_funds"      },
    MethodDesc { kind: KIND_MUTATE, name: "refund_buyer"       },
    MethodDesc { kind: KIND_MUTATE, name: "freeze_escrow"      },
    MethodDesc { kind: KIND_MUTATE, name: "resolve_dispute"    },
];

#[no_mangle]
pub unsafe extern "C" fn init() {}

#[no_mangle]
pub unsafe extern "C" fn method_kind_data() -> u64 {
    let buf = encode_method_kind_data(METHODS);
    write_output(&buf)
}

#[no_mangle]
pub unsafe extern "C" fn create_escrow(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: CreateEscrowParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let result = EscrowApplet::create_escrow(&mut rt, params);
    let encoded = match result {
        Ok(hash) => encode_ok(&hash),
        Err(e)   => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn lock_funds(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: LockFundsParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match EscrowApplet::lock_funds(&mut rt, params) {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn confirm_shipment(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: ConfirmShipmentParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match EscrowApplet::confirm_shipment(&mut rt, params) {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn confirm_delivery(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: ConfirmDeliveryParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match EscrowApplet::confirm_delivery(&mut rt, params) {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn release_funds(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: ReleaseFundsParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match EscrowApplet::release_funds(&mut rt, params) {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn refund_buyer(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: RefundBuyerParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match EscrowApplet::refund_buyer(&mut rt, params) {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn freeze_escrow(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: FreezeEscrowParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match EscrowApplet::freeze_escrow(&mut rt, params) {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn resolve_dispute(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: ResolveDisputeParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match EscrowApplet::resolve_dispute(&mut rt, params) {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}