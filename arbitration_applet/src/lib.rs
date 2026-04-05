//! arbitration_applet — dispute lifecycle with Weilliptic runtime wrapper.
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
    deserialize, dispute_key, evidence_key, serialize, sha256_cat,
    AcpError, Address, AppletEvent, DisputeCase, DisputeOutcome,
    DisputeStatus, Evidence, Hash, WadkRuntime,
    wadk_runtime::{
        encode_error, encode_method_kind_data, encode_ok,
        HostRuntime, MethodDesc, KIND_MUTATE,
        read_input, write_output,
    },
};
use borsh::{BorshDeserialize, BorshSerialize};

// ═══════════════════════════════════════════════════════════════════
// ── EXISTING BUSINESS LOGIC (unchanged) ────────────────────────────
// ═══════════════════════════════════════════════════════════════════

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct OpenDisputeParams {
    pub escrow_id:          Hash,
    pub respondent:         Address,
    pub escrow_applet_id:   Address,
    pub audit_summary_hash: Hash,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct SubmitEvidenceParams {
    pub dispute_id:    Hash,
    pub evidence_hash: Hash,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct AssignArbitratorParams {
    pub dispute_id: Hash,
    pub arbitrator: Address,
    pub admin:      Address,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct ResolveDisputeParams {
    pub dispute_id:       Hash,
    pub outcome:          DisputeOutcome,
    pub escrow_applet_id: Address,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct InitialiseParams {
    pub admin: Address,
}

fn admin_key() -> &'static [u8] { b"admin" }

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
struct FreezeCall { escrow_id: Hash }

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
struct EscrowResolveCall { escrow_id: Hash, pay_seller: bool }

pub struct ArbitrationApplet;

impl ArbitrationApplet {
    pub fn initialise<R: WadkRuntime>(rt: &mut R, admin: Address) -> Result<(), AcpError> {
        rt.storage_set(admin_key(), &admin);
        Ok(())
    }

    pub fn open_dispute<R: WadkRuntime>(
        rt: &mut R,
        params: OpenDisputeParams,
    ) -> Result<Hash, AcpError> {
        let ctx = rt.context().clone();
        let dispute_id = sha256_cat(&params.escrow_id, &ctx.caller);

        if rt.storage_get(&dispute_key(&dispute_id)).is_some() {
            return Err(AcpError::AlreadyExists);
        }

        let case = DisputeCase {
            dispute_id,
            escrow_id:    params.escrow_id,
            claimant:     ctx.caller,
            respondent:   params.respondent,
            status:       DisputeStatus::Open,
            outcome:      DisputeOutcome::Pending,
            arbitrator:   None,
            summary_hash: Some(params.audit_summary_hash),
            opened_at:    ctx.timestamp,
            resolved_at:  None,
        };

        rt.storage_set(&dispute_key(&dispute_id), &serialize(&case)?);

        let freeze = FreezeCall { escrow_id: params.escrow_id };
        rt.call_applet(&params.escrow_applet_id, "freeze_escrow", &serialize(&freeze)?)?;

        rt.emit_event(AppletEvent {
            topic: "dispute_opened".into(),
            data:  serialize(&case)?,
        });
        Ok(dispute_id)
    }

    pub fn submit_evidence<R: WadkRuntime>(
        rt: &mut R,
        params: SubmitEvidenceParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let case = Self::load_case(rt, &params.dispute_id)?;

        if ctx.caller != case.claimant && ctx.caller != case.respondent {
            return Err(AcpError::Unauthorized);
        }
        if case.status == DisputeStatus::Resolved {
            return Err(AcpError::InvalidTransition);
        }

        let evidence = Evidence {
            dispute_id:    params.dispute_id,
            submitter:     ctx.caller,
            evidence_hash: params.evidence_hash,
            submitted_at:  ctx.timestamp,
        };

        rt.storage_set(
            &evidence_key(&params.dispute_id, &ctx.caller),
            &serialize(&evidence)?,
        );
        rt.emit_event(AppletEvent {
            topic: "evidence_submitted".into(),
            data:  serialize(&evidence)?,
        });
        Ok(())
    }

    pub fn assign_arbitrator<R: WadkRuntime>(
        rt: &mut R,
        params: AssignArbitratorParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let stored_admin = rt.storage_get(admin_key()).ok_or(AcpError::NotFound)?;
        if stored_admin.as_slice() != ctx.caller.as_slice() {
            return Err(AcpError::Unauthorized);
        }

        let mut case = Self::load_case(rt, &params.dispute_id)?;
        if case.status != DisputeStatus::Open {
            return Err(AcpError::InvalidTransition);
        }

        case.arbitrator = Some(params.arbitrator);
        case.status     = DisputeStatus::Assigned;
        rt.storage_set(&dispute_key(&params.dispute_id), &serialize(&case)?);
        rt.emit_event(AppletEvent {
            topic: "arbitrator_assigned".into(),
            data:  serialize(&case)?,
        });
        Ok(())
    }

    pub fn resolve_dispute<R: WadkRuntime>(
        rt: &mut R,
        params: ResolveDisputeParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let mut case = Self::load_case(rt, &params.dispute_id)?;

        if case.arbitrator != Some(ctx.caller) {
            return Err(AcpError::Unauthorized);
        }
        if case.status != DisputeStatus::Assigned {
            return Err(AcpError::InvalidTransition);
        }
        if params.outcome == DisputeOutcome::Pending {
            return Err(AcpError::InvalidInput);
        }

        case.outcome     = params.outcome.clone();
        case.status      = DisputeStatus::Resolved;
        case.resolved_at = Some(ctx.timestamp);
        rt.storage_set(&dispute_key(&params.dispute_id), &serialize(&case)?);

        let pay_seller = params.outcome == DisputeOutcome::FavorSeller;
        let escrow_resolve = EscrowResolveCall { escrow_id: case.escrow_id, pay_seller };
        rt.call_applet(
            &params.escrow_applet_id,
            "resolve_dispute",
            &serialize(&escrow_resolve)?,
        )?;

        rt.emit_event(AppletEvent {
            topic: "dispute_resolved".into(),
            data:  serialize(&case)?,
        });
        Ok(())
    }

    fn load_case<R: WadkRuntime>(rt: &R, id: &Hash) -> Result<DisputeCase, AcpError> {
        let bytes = rt.storage_get(&dispute_key(id)).ok_or(AcpError::NotFound)?;
        deserialize(&bytes)
    }
}

// ═══════════════════════════════════════════════════════════════════
// ── WEILLIPTIC RUNTIME WRAPPER ─────────────────────────────────────
// ═══════════════════════════════════════════════════════════════════

static METHODS: &[MethodDesc] = &[
    MethodDesc { kind: KIND_MUTATE, name: "initialise"         },
    MethodDesc { kind: KIND_MUTATE, name: "open_dispute"       },
    MethodDesc { kind: KIND_MUTATE, name: "submit_evidence"    },
    MethodDesc { kind: KIND_MUTATE, name: "assign_arbitrator"  },
    MethodDesc { kind: KIND_MUTATE, name: "resolve_dispute"    },
];

#[no_mangle]
pub unsafe extern "C" fn init() {}

#[no_mangle]
pub unsafe extern "C" fn method_kind_data() -> u64 {
    write_output(&encode_method_kind_data(METHODS))
}

#[no_mangle]
pub unsafe extern "C" fn initialise(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: InitialiseParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match ArbitrationApplet::initialise(&mut rt, params.admin) {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn open_dispute(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: OpenDisputeParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match ArbitrationApplet::open_dispute(&mut rt, params) {
        Ok(hash) => encode_ok(&hash),
        Err(e)   => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn submit_evidence(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: SubmitEvidenceParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match ArbitrationApplet::submit_evidence(&mut rt, params) {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn assign_arbitrator(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: AssignArbitratorParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match ArbitrationApplet::assign_arbitrator(&mut rt, params) {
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
    let encoded = match ArbitrationApplet::resolve_dispute(&mut rt, params) {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}