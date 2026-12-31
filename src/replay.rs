//! Bounded, cross-worker single-use ledger in an NGINX shared-memory zone.

use std::{ffi::c_void, mem, ptr};

use ngx::{
    core::Status,
    ffi::{
        ngx_conf_t, ngx_int_t, ngx_shared_memory_add, ngx_shm_zone_t, ngx_shmtx_lock,
        ngx_shmtx_unlock, ngx_slab_calloc, ngx_slab_pool_t, ngx_str_t,
    },
};
use rand::{TryRngCore, rngs::OsRng};
use sha2::{Digest, Sha256};

use crate::config::Config;

#[repr(C)]
struct Header {
    magic: u64,
    capacity: usize,
    instance_nonce: [u8; 32],
}
const MAGIC: u64 = 0x42465245504c5931;
#[repr(C)]
#[derive(Clone, Copy)]
struct Slot {
    digest: [u8; 32],
    expires: u64,
}

pub enum Result {
    Accepted,
    Reused,
    Full,
}

/// Called once while NGINX parses a fresh configuration cycle.
pub unsafe fn configure(cf: *mut ngx_conf_t, config: &Config) -> Option<*mut ngx_shm_zone_t> {
    let mut name = unsafe { ngx_str_t::from_str((*cf).pool, &config.replay_zone_name) };
    if name.data.is_null() {
        return None;
    }
    let zone = unsafe {
        ngx_shared_memory_add(
            cf,
            &mut name,
            config.replay_zone_bytes,
            (&raw mut crate::nginx::ngx_http_botfilter_module).cast(),
        )
    };
    if zone.is_null() {
        return None;
    }
    unsafe {
        (*zone).data = config.replay_slots as *mut c_void;
        (*zone).init = Some(initialize);
    }
    Some(zone)
}

unsafe extern "C" fn initialize(zone: *mut ngx_shm_zone_t, _: *mut c_void) -> ngx_int_t {
    let capacity = unsafe { (*zone).data as usize };
    let pool = unsafe { (*zone).shm.addr.cast::<ngx_slab_pool_t>() };
    if pool.is_null() || capacity == 0 {
        return Status::NGX_ERROR.into();
    }
    let existing = unsafe { (*pool).data.cast::<Header>() };
    if !existing.is_null() {
        return if unsafe { (*existing).capacity == capacity && (*existing).magic == MAGIC } {
            Status::NGX_OK
        } else {
            Status::NGX_ERROR
        }
        .into();
    }
    let Some(size) = capacity
        .checked_mul(mem::size_of::<Slot>())
        .and_then(|n| n.checked_add(mem::size_of::<Header>()))
    else {
        return Status::NGX_ERROR.into();
    };
    let header = unsafe { ngx_slab_calloc(pool, size).cast::<Header>() };
    if header.is_null() {
        return Status::NGX_ERROR.into();
    }
    let mut nonce = [0u8; 32];
    if OsRng.try_fill_bytes(&mut nonce).is_err() {
        return Status::NGX_ERROR.into();
    }
    unsafe {
        (*header).magic = MAGIC;
        (*header).capacity = capacity;
        (*header).instance_nonce = nonce;
        (*pool).data = header.cast();
    }
    Status::NGX_OK.into()
}

/// A new zone (and therefore a full restart) gets a new challenge namespace.
pub unsafe fn instance_nonce(zone: *mut ngx_shm_zone_t) -> Option<[u8; 32]> {
    if zone.is_null() {
        return None;
    }
    let pool = unsafe { (*zone).shm.addr.cast::<ngx_slab_pool_t>() };
    if pool.is_null() {
        return None;
    }
    let header = unsafe { (*pool).data.cast::<Header>() };
    if header.is_null() || unsafe { (*header).magic != MAGIC } {
        return None;
    }
    Some(unsafe { (*header).instance_nonce })
}

struct Guard(*mut ngx::ffi::ngx_shmtx_t);
impl Drop for Guard {
    fn drop(&mut self) {
        unsafe { ngx_shmtx_unlock(self.0) }
    }
}

/// Consume an authenticated check, issuance or verification key. A full probe set fails closed.
pub unsafe fn consume(zone: *mut ngx_shm_zone_t, ticket: &str, now: u64, ttl: u64) -> Result {
    unsafe { lookup(zone, ticket, now, Some(ttl)) }
}

/// Avoid taking a prepared CAPTCHA on retries. The later consume is still atomic.
pub unsafe fn available(zone: *mut ngx_shm_zone_t, ticket: &str, now: u64) -> Result {
    unsafe { lookup(zone, ticket, now, None) }
}

unsafe fn lookup(zone: *mut ngx_shm_zone_t, ticket: &str, now: u64, ttl: Option<u64>) -> Result {
    if zone.is_null() {
        return Result::Full;
    }
    let pool = unsafe { (*zone).shm.addr.cast::<ngx_slab_pool_t>() };
    if pool.is_null() {
        return Result::Full;
    }
    let mutex = unsafe { ptr::addr_of_mut!((*pool).mutex) };
    unsafe {
        ngx_shmtx_lock(mutex);
    }
    let _guard = Guard(mutex);
    let header = unsafe { (*pool).data.cast::<Header>() };
    if header.is_null() {
        return Result::Full;
    }
    let capacity = unsafe { (*header).capacity };
    if capacity < 8 {
        return Result::Full;
    }
    let digest: [u8; 32] = Sha256::digest(ticket.as_bytes()).into();
    let first = u64::from_le_bytes(digest[..8].try_into().unwrap()) as usize % capacity;
    let slots = unsafe { header.add(1).cast::<Slot>() };
    let mut free = None;
    for offset in 0..8 {
        let slot = unsafe { &mut *slots.add((first + offset) % capacity) };
        if slot.expires > now && slot.digest == digest {
            return Result::Reused;
        }
        if slot.expires <= now && free.is_none() {
            free = Some(slot as *mut Slot);
        }
    }
    let Some(slot) = free else {
        return Result::Full;
    };
    if let Some(ttl) = ttl {
        unsafe {
            (*slot).digest = digest;
            (*slot).expires = now.saturating_add(ttl);
        }
    }
    Result::Accepted
}
