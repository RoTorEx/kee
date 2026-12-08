use crate::audit::Caller;
use anyhow::{Result, ensure};
use core_foundation_sys::{
    base::{CFRelease, CFTypeRef, kCFAllocatorDefault},
    data::{CFDataCreate, CFDataGetBytePtr, CFDataGetLength, CFDataRef},
    dictionary::{CFDictionaryCreate, CFDictionaryGetCount, CFDictionaryGetValue, CFDictionaryRef},
    number::{CFNumberGetValue, CFNumberRef, kCFNumberSInt32Type},
    string::CFStringRef,
};
use std::{io, mem, os::fd::AsRawFd, os::unix::net::UnixStream, ptr, slice};

// Security.framework flags from SecCode.h and CSCommon.h.
const DYNAMIC_INFORMATION: u32 = 1 << 3;
const HARDENED_RUNTIME: u32 = 0x0001_0000;
const DEBUGGED: u32 = 0x1000_0000;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecGuestAttributeAudit: CFStringRef;
    static kSecCodeInfoFlags: CFStringRef;
    static kSecCodeInfoStatus: CFStringRef;
    static kSecCodeInfoUnique: CFStringRef;
    static kSecCodeInfoEntitlementsDict: CFStringRef;
    fn SecCodeCopySelf(flags: u32, code: *mut CFTypeRef) -> i32;
    fn SecCodeCopyGuestWithAttributes(
        host: CFTypeRef,
        attributes: CFDictionaryRef,
        flags: u32,
        code: *mut CFTypeRef,
    ) -> i32;
    fn SecCodeCheckValidity(code: CFTypeRef, flags: u32, requirement: CFTypeRef) -> i32;
    fn SecCodeCopySigningInformation(code: CFTypeRef, flags: u32, info: *mut CFTypeRef) -> i32;
}

struct Owned(CFTypeRef);

impl Drop for Owned {
    fn drop(&mut self) {
        // Every Owned instance receives one reference from a Create or Copy call.
        unsafe { CFRelease(self.0) };
    }
}

fn code_result(status: i32, object: CFTypeRef) -> Result<Owned> {
    ensure!(
        status == 0 && !object.is_null(),
        "macOS code validation failed ({status})"
    );
    Ok(Owned(object))
}

fn signing_number(info: CFDictionaryRef, key: CFStringRef) -> Result<u32> {
    let mut value = 0i32;
    // Security.framework returns CFNumbers for these keys, owned by info.
    unsafe {
        let number = CFDictionaryGetValue(info, key.cast()) as CFNumberRef;
        ensure!(
            !number.is_null()
                && CFNumberGetValue(number, kCFNumberSInt32Type, (&mut value as *mut i32).cast()),
            "Missing macOS signing flags"
        );
    }
    Ok(value as u32)
}

fn checked_cdhash(code: &Owned) -> Result<String> {
    let mut info = ptr::null();
    // Dynamic validation checks the running code before consulting its signature.
    let info = unsafe {
        ensure!(
            SecCodeCheckValidity(code.0, 0, ptr::null()) == 0,
            "Invalid macOS code signature"
        );
        code_result(
            SecCodeCopySigningInformation(code.0, DYNAMIC_INFORMATION, &mut info),
            info,
        )?
    };
    let dictionary = info.0 as CFDictionaryRef;
    // The returned objects are borrowed from the retained signing dictionary.
    unsafe {
        let flags = signing_number(dictionary, kSecCodeInfoFlags)?;
        let status = signing_number(dictionary, kSecCodeInfoStatus)?;
        let entitlements = CFDictionaryGetValue(dictionary, kSecCodeInfoEntitlementsDict.cast())
            as CFDictionaryRef;
        ensure!(
            flags & HARDENED_RUNTIME != 0
                && status & DEBUGGED == 0
                && (entitlements.is_null() || CFDictionaryGetCount(entitlements) == 0),
            "Session code must use Hardened Runtime with no entitlements or active debugger"
        );
        let data = CFDictionaryGetValue(dictionary, kSecCodeInfoUnique.cast()) as CFDataRef;
        ensure!(
            !data.is_null() && CFDataGetLength(data) == 20,
            "Missing macOS CDHash"
        );
        Ok(slice::from_raw_parts(CFDataGetBytePtr(data), 20)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }
}

pub(super) fn check_self() -> Result<()> {
    let mut code = ptr::null();
    // SecCodeCopySelf returns a retained reference to this running process.
    let code = unsafe { code_result(SecCodeCopySelf(0, &mut code), code)? };
    checked_cdhash(&code)?;
    Ok(())
}

pub(super) struct Peer {
    audit_token: [u32; 8],
    pub caller: Caller,
}

impl Peer {
    pub fn from_socket(socket: &UnixStream) -> Result<Self> {
        let fd = socket.as_raw_fd();
        let mut audit_token = [0u32; 8];
        let mut size = mem::size_of_val(&audit_token) as libc::socklen_t;
        // Darwin supplies the socket peer's audit_token_t, including PID version.
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERTOKEN,
                audit_token.as_mut_ptr().cast(),
                &mut size,
            )
        };
        ensure!(
            result == 0,
            "Cannot read socket peer audit token: {}",
            io::Error::last_os_error()
        );
        ensure!(
            size as usize == mem::size_of_val(&audit_token),
            "Incomplete socket peer audit token"
        );
        Ok(Self {
            audit_token,
            // Effective UID and PID in Darwin's audit_token_t. The full token,
            // including the PID version, is used for authentication below.
            caller: Caller {
                uid: audit_token[1],
                pid: audit_token[5] as i32,
                parent_pid: None,
                reported_session: None,
            },
        })
    }

    pub fn verify(&self, expected: &str) -> Result<()> {
        let mut code = ptr::null();
        // Both Create calls retain their results. The temporary dictionary borrows
        // the audit data until Security.framework has resolved the guest.
        let code = unsafe {
            let token = CFDataCreate(
                kCFAllocatorDefault,
                self.audit_token.as_ptr().cast(),
                mem::size_of_val(&self.audit_token) as isize,
            );
            ensure!(!token.is_null(), "Cannot allocate peer audit data");
            let token = Owned(token.cast());
            let key = kSecGuestAttributeAudit.cast();
            let dictionary = CFDictionaryCreate(
                kCFAllocatorDefault,
                &key,
                &token.0,
                1,
                ptr::null(),
                ptr::null(),
            );
            ensure!(
                !dictionary.is_null(),
                "Cannot allocate peer audit attributes"
            );
            let dictionary = Owned(dictionary.cast());
            code_result(
                SecCodeCopyGuestWithAttributes(ptr::null(), dictionary.0.cast(), 0, &mut code),
                code,
            )?
        };
        ensure!(
            checked_cdhash(&code)?.eq_ignore_ascii_case(expected),
            "Socket peer does not match the approved CDHash"
        );
        Ok(())
    }
}
