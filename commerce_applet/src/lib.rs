//! commerce_applet — listings, offers, and autonomous negotiation.
//!
//! Entrypoints (unchanged business logic)
//! ───────────
//! create_listing / update_price / deactivate
//! submit_offer / accept_offer / reject_offer
//! get_listing / get_offer
//!
//! Runtime wrapper (new) — exports required by Weilliptic:
//!   __new  __free  init  method_kind_data
//!   + one export per entrypoint
// ── Allocator symbols required by Weilliptic host ──────────────
#![no_std]
extern crate alloc;
use alloc::{string::String, vec, vec::Vec};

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
pub unsafe extern "C" fn __free(_ptr: u32) {
    // bump allocator — no-op, host recycles linear memory between calls
}

#[no_mangle]
pub unsafe extern "C" fn __applet_alloc(size: u32) -> u32 { _bump(size as usize) }

use acp_shared::{
    deserialize, listing_key, offer_key, serialize,
    sha256,
    AcpError, Address, AppletEvent, Hash, Listing, Offer, WadkRuntime,
    wadk_runtime::{
        self, encode_error, encode_method_kind_data, encode_ok,
        HostRuntime, MethodDesc, KIND_MUTATE, KIND_QUERY,
        read_input, write_output,
    },
};
use borsh::{BorshDeserialize, BorshSerialize};

// ═══════════════════════════════════════════════════════════════════
// ── EXISTING BUSINESS LOGIC (unchanged) ────────────────────────────
// ═══════════════════════════════════════════════════════════════════

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct CreateListingParams {
    pub title:       String,
    pub description: String,
    pub price_wusd:  u64,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct UpdatePriceParams {
    pub listing_id:     Hash,
    pub new_price_wusd: u64,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct DeactivateParams {
    pub listing_id: Hash,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct SubmitOfferParams {
    pub listing_id:    Hash,
    pub offered_price: u64,
    pub message:       String,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct AcceptOfferParams {
    pub offer_id:         Hash,
    pub escrow_applet_id: Address,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct RejectOfferParams {
    pub offer_id: Hash,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct NegotiationState {
    pub listing_id:    Hash,
    pub round:         u32,
    pub last_offer_id: Option<Hash>,
    pub locked:        bool,
}

fn negotiation_key(listing_id: &Hash) -> Vec<u8> {
    let mut k = b"negotiation:".to_vec();
    k.extend_from_slice(listing_id);
    k
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
struct EscrowCreateCall {
    listing_id:  Hash,
    offer_id:    Hash,
    buyer:       Address,
    seller:      Address,
    amount_wusd: u64,
}

pub struct CommerceApplet;

impl CommerceApplet {
    pub fn create_listing<R: WadkRuntime>(
        rt: &mut R,
        params: CreateListingParams,
    ) -> Result<Hash, AcpError> {
        if params.title.is_empty() || params.price_wusd == 0 {
            return Err(AcpError::InvalidInput);
        }
        let ctx = rt.context().clone();
        let mut seed = Vec::with_capacity(32 + params.title.len() + 8);
        seed.extend_from_slice(&ctx.caller);
        seed.extend_from_slice(params.title.as_bytes());
        seed.extend_from_slice(&ctx.timestamp.to_le_bytes());
        let listing_id = sha256(&seed);

        if rt.storage_get(&listing_key(&listing_id)).is_some() {
            return Err(AcpError::AlreadyExists);
        }

        let listing = Listing {
            listing_id,
            seller: ctx.caller,
            title: params.title,
            description: params.description,
            price_wusd: params.price_wusd,
            created_at: ctx.timestamp,
            active: true,
        };

        rt.storage_set(&listing_key(&listing_id), &serialize(&listing)?);

        let neg = NegotiationState {
            listing_id,
            round: 0,
            last_offer_id: None,
            locked: false,
        };
        rt.storage_set(&negotiation_key(&listing_id), &serialize(&neg)?);

        rt.emit_event(AppletEvent {
            topic: "listing_created".into(),
            data:  serialize(&listing)?,
        });

        Ok(listing_id)
    }

    pub fn update_price<R: WadkRuntime>(
        rt: &mut R,
        params: UpdatePriceParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let mut listing = Self::load_listing(rt, &params.listing_id)?;

        if listing.seller != ctx.caller {
            return Err(AcpError::Unauthorized);
        }
        if !listing.active {
            return Err(AcpError::InvalidTransition);
        }
        let neg = Self::load_negotiation(rt, &params.listing_id)?;
        if neg.locked {
            return Err(AcpError::Frozen);
        }

        listing.price_wusd = params.new_price_wusd;
        rt.storage_set(&listing_key(&params.listing_id), &serialize(&listing)?);

        rt.emit_event(AppletEvent {
            topic: "listing_price_updated".into(),
            data:  serialize(&listing)?,
        });
        Ok(())
    }

    pub fn deactivate<R: WadkRuntime>(
        rt: &mut R,
        params: DeactivateParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let mut listing = Self::load_listing(rt, &params.listing_id)?;

        if listing.seller != ctx.caller {
            return Err(AcpError::Unauthorized);
        }
        let neg = Self::load_negotiation(rt, &params.listing_id)?;
        if neg.locked {
            return Err(AcpError::Frozen);
        }

        listing.active = false;
        rt.storage_set(&listing_key(&params.listing_id), &serialize(&listing)?);

        rt.emit_event(AppletEvent {
            topic: "listing_deactivated".into(),
            data:  serialize(&listing)?,
        });
        Ok(())
    }

    pub fn submit_offer<R: WadkRuntime>(
        rt: &mut R,
        params: SubmitOfferParams,
    ) -> Result<Hash, AcpError> {
        let ctx = rt.context().clone();
        let listing = Self::load_listing(rt, &params.listing_id)?;

        if !listing.active {
            return Err(AcpError::InvalidTransition);
        }
        if params.offered_price == 0 {
            return Err(AcpError::InvalidInput);
        }

        let mut neg = Self::load_negotiation(rt, &params.listing_id)?;
        if neg.locked {
            return Err(AcpError::Frozen);
        }

        let mut seed = Vec::new();
        seed.extend_from_slice(&params.listing_id);
        seed.extend_from_slice(&ctx.caller);
        seed.extend_from_slice(&neg.round.to_le_bytes());
        seed.extend_from_slice(&params.offered_price.to_le_bytes());
        let offer_id = sha256(&seed);

        let offer = Offer {
            offer_id,
            listing_id: params.listing_id,
            buyer: ctx.caller,
            offered_price: params.offered_price,
            message: params.message,
            created_at: ctx.timestamp,
            accepted: false,
        };

        rt.storage_set(&offer_key(&offer_id), &serialize(&offer)?);

        neg.round += 1;
        neg.last_offer_id = Some(offer_id);
        rt.storage_set(&negotiation_key(&params.listing_id), &serialize(&neg)?);

        rt.emit_event(AppletEvent {
            topic: "offer_submitted".into(),
            data:  serialize(&offer)?,
        });

        Ok(offer_id)
    }

    pub fn accept_offer<R: WadkRuntime>(
        rt: &mut R,
        params: AcceptOfferParams,
    ) -> Result<Hash, AcpError> {
        let ctx = rt.context().clone();
        let mut offer = Self::load_offer(rt, &params.offer_id)?;
        let listing = Self::load_listing(rt, &offer.listing_id)?;

        if listing.seller != ctx.caller {
            return Err(AcpError::Unauthorized);
        }
        if offer.accepted {
            return Err(AcpError::AlreadyExists);
        }
        let mut neg = Self::load_negotiation(rt, &offer.listing_id)?;
        if neg.locked {
            return Err(AcpError::Frozen);
        }

        offer.accepted = true;
        rt.storage_set(&offer_key(&params.offer_id), &serialize(&offer)?);

        neg.locked = true;
        rt.storage_set(&negotiation_key(&offer.listing_id), &serialize(&neg)?);

        let escrow_params = EscrowCreateCall {
            listing_id:  offer.listing_id,
            offer_id:    params.offer_id,
            buyer:       offer.buyer,
            seller:      listing.seller,
            amount_wusd: offer.offered_price,
        };
        let raw = serialize(&escrow_params)?;
        let result = rt.call_applet(
            &params.escrow_applet_id,
            "create_escrow",
            &raw,
        )?;
        let escrow_id: Hash = deserialize(&result)?;

        rt.emit_event(AppletEvent {
            topic: "offer_accepted".into(),
            data:  serialize(&offer)?,
        });

        Ok(escrow_id)
    }

    pub fn reject_offer<R: WadkRuntime>(
        rt: &mut R,
        params: RejectOfferParams,
    ) -> Result<(), AcpError> {
        let ctx = rt.context().clone();
        let offer = Self::load_offer(rt, &params.offer_id)?;
        let listing = Self::load_listing(rt, &offer.listing_id)?;

        if listing.seller != ctx.caller {
            return Err(AcpError::Unauthorized);
        }
        if offer.accepted {
            return Err(AcpError::InvalidTransition);
        }

        rt.emit_event(AppletEvent {
            topic: "offer_rejected".into(),
            data:  serialize(&offer)?,
        });
        Ok(())
    }

    pub fn get_listing<R: WadkRuntime>(
        rt: &R,
        listing_id: &Hash,
    ) -> Result<Listing, AcpError> {
        Self::load_listing(rt, listing_id)
    }

    pub fn get_offer<R: WadkRuntime>(
        rt: &R,
        offer_id: &Hash,
    ) -> Result<Offer, AcpError> {
        Self::load_offer(rt, offer_id)
    }

    fn load_listing<R: WadkRuntime>(rt: &R, id: &Hash) -> Result<Listing, AcpError> {
        let bytes = rt.storage_get(&listing_key(id)).ok_or(AcpError::NotFound)?;
        deserialize(&bytes)
    }

    fn load_offer<R: WadkRuntime>(rt: &R, id: &Hash) -> Result<Offer, AcpError> {
        let bytes = rt.storage_get(&offer_key(id)).ok_or(AcpError::NotFound)?;
        deserialize(&bytes)
    }

    fn load_negotiation<R: WadkRuntime>(
        rt: &R,
        listing_id: &Hash,
    ) -> Result<NegotiationState, AcpError> {
        let bytes = rt
            .storage_get(&negotiation_key(listing_id))
            .ok_or(AcpError::NotFound)?;
        deserialize(&bytes)
    }
}

// ═══════════════════════════════════════════════════════════════════
// ── WEILLIPTIC RUNTIME WRAPPER (new — does not touch logic above) ──
// ═══════════════════════════════════════════════════════════════════
//
// Naming convention for every exported symbol:
//
//   init              — called once at deploy, no params
//   method_kind_data  — returns method descriptor buffer
//   __new / __free    — allocator (provided by acp_shared::wadk_runtime)
//
//   create_listing    — mutate
//   update_price      — mutate
//   deactivate        — mutate
//   submit_offer      — mutate
//   accept_offer      — mutate
//   reject_offer      — mutate
//   get_listing       — query
//   get_offer         — query
//
// Each entrypoint follows this uniform pattern:
//
//   #[no_mangle]
//   pub unsafe extern "C" fn method_name(ptr: u32, len: u32) -> u64 {
//       let input  = read_input(ptr, len);
//       let params = deserialize(input).unwrap_or_else(…);
//       let mut rt = HostRuntime::from_host();
//       let result = CommerceApplet::method_name(&mut rt, params);
//       let encoded = match result { Ok(v) => encode_ok(&v), Err(e) => encode_error(e) };
//       write_output(&encoded)
//   }

/// Descriptor table for all commerce_applet methods.
/// Order does not matter; the host looks up entries by name.
static METHODS: &[MethodDesc] = &[
    MethodDesc { kind: KIND_MUTATE, name: "create_listing"  },
    MethodDesc { kind: KIND_MUTATE, name: "update_price"    },
    MethodDesc { kind: KIND_MUTATE, name: "deactivate"      },
    MethodDesc { kind: KIND_MUTATE, name: "submit_offer"    },
    MethodDesc { kind: KIND_MUTATE, name: "accept_offer"    },
    MethodDesc { kind: KIND_MUTATE, name: "reject_offer"    },
    MethodDesc { kind: KIND_QUERY,  name: "get_listing"     },
    MethodDesc { kind: KIND_QUERY,  name: "get_offer"       },
];
// ── Mandatory platform exports ─────────────────────────────────────

/// Called once by the Weilliptic host immediately after deployment.
/// Performs any one-time initialisation.  commerce_applet has no
/// deploy-time state, so this is a no-op beyond confirming liveness.
#[no_mangle]
pub unsafe extern "C" fn init() {
    // No persistent initialisation required for commerce_applet.
    // The function must exist and return cleanly.
}

/// Returns a Borsh-encoded method descriptor buffer so the host can
/// classify each entrypoint as mutate or query.
///
/// Return value encoding: high 32 bits = ptr, low 32 bits = len.
#[no_mangle]
pub unsafe extern "C" fn method_kind_data() -> u64 {
    let buf = encode_method_kind_data(METHODS);
    write_output(&buf)
}

// ── Mutate entrypoints ─────────────────────────────────────────────

#[no_mangle]
pub unsafe extern "C" fn create_listing(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: CreateListingParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let result = CommerceApplet::create_listing(&mut rt, params);
    let encoded = match result {
        Ok(hash) => encode_ok(&hash),
        Err(e)   => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn update_price(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: UpdatePriceParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let result = CommerceApplet::update_price(&mut rt, params);
    let encoded = match result {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn deactivate(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: DeactivateParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let result = CommerceApplet::deactivate(&mut rt, params);
    let encoded = match result {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn submit_offer(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: SubmitOfferParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let result = CommerceApplet::submit_offer(&mut rt, params);
    let encoded = match result {
        Ok(hash) => encode_ok(&hash),
        Err(e)   => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn accept_offer(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: AcceptOfferParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let result = CommerceApplet::accept_offer(&mut rt, params);
    let encoded = match result {
        Ok(hash) => encode_ok(&hash),
        Err(e)   => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn reject_offer(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: RejectOfferParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let result = CommerceApplet::reject_offer(&mut rt, params);
    let encoded = match result {
        Ok(()) => encode_ok(&[]),
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

// ── Query entrypoints ──────────────────────────────────────────────

#[no_mangle]
pub unsafe extern "C" fn get_listing(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let listing_id: Hash = match deserialize(input) {
        Ok(h)  => h,
        Err(e) => return write_output(&encode_error(e)),
    };
    let rt = HostRuntime::from_host();
    let result = CommerceApplet::get_listing(&rt, &listing_id);
    let encoded = match result {
        Ok(listing) => match serialize(&listing) {
            Ok(bytes) => encode_ok(&bytes),
            Err(e)    => encode_error(e),
        },
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn get_offer(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let offer_id: Hash = match deserialize(input) {
        Ok(h)  => h,
        Err(e) => return write_output(&encode_error(e)),
    };
    let rt = HostRuntime::from_host();
    let result = CommerceApplet::get_offer(&rt, &offer_id);
    let encoded = match result {
        Ok(offer) => match serialize(&offer) {
            Ok(bytes) => encode_ok(&bytes),
            Err(e)    => encode_error(e),
        },
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}