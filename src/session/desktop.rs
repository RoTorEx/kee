use anyhow::{Result, ensure};
use std::{
    ffi::{CString, c_char, c_void},
    ptr::NonNull,
    time::Duration,
};

const MAX_SAMPLE_AGE: Duration = Duration::from_millis(500);

#[derive(Default)]
pub(crate) struct Gate {
    sample: Option<(u64, bool)>,
    observed_at: Duration,
    generation: u64,
}

impl Gate {
    pub fn record(&mut self, sample: (u64, bool), now: Duration) {
        if self.sample != Some(sample) || now.saturating_sub(self.observed_at) >= MAX_SAMPLE_AGE {
            self.generation += 1;
        }
        self.sample = Some(sample);
        self.observed_at = now;
    }

    pub fn active_generation(&self, now: Duration) -> Option<u64> {
        (self.sample.is_some_and(|(_, active)| active)
            && now.saturating_sub(self.observed_at) < MAX_SAMPLE_AGE)
            .then_some(self.generation)
    }
}

unsafe extern "C" {
    fn kee_desktop_start() -> *mut c_void;
    fn kee_desktop_sample(handle: *mut c_void, generation: *mut u64) -> i32;
    fn kee_desktop_stop(handle: *mut c_void);
    fn kee_touch_id_available() -> i32;
    fn kee_touch_id_authenticate(reason: *const c_char) -> i32;
}

pub fn touch_id_available() -> bool {
    unsafe { kee_touch_id_available() == 1 }
}

pub fn touch_id_authenticate(reason: &str) -> Result<bool> {
    let text = CString::new(reason)?;
    Ok(unsafe { kee_touch_id_authenticate(text.as_ptr()) == 1 })
}

pub(crate) struct Desktop(NonNull<c_void>);

impl Desktop {
    pub fn start() -> Result<Self> {
        // The non-Send handle stays on the AppKit main thread through Drop.
        ensure!(
            unsafe { libc::pthread_main_np() } != 0,
            "Start the desktop monitor on the main thread"
        );
        let handle = NonNull::new(unsafe { kee_desktop_start() }).ok_or_else(|| {
            anyhow::anyhow!("Kee session requires a local macOS 12+ graphical security session")
        })?;
        Ok(Self(handle))
    }

    pub fn sample(&self) -> (u64, bool) {
        let mut generation = 0;
        // The AppKit shim owns the observers and writes into the stack slot synchronously.
        let available = unsafe { kee_desktop_sample(self.0.as_ptr(), &mut generation) };
        (generation, available == 1)
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        unsafe { kee_desktop_stop(self.0.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stalled_observer_revokes_existing_authority_even_if_it_returns_active() {
        let mut gate = Gate::default();
        let start = Duration::from_secs(10);
        assert_eq!(gate.active_generation(start), None);
        gate.record((0, true), start);
        let initial = gate.active_generation(start).unwrap();
        gate.record((0, true), start + Duration::from_millis(40));
        assert_eq!(
            gate.active_generation(start + Duration::from_millis(40)),
            Some(initial)
        );
        let resumed = start + Duration::from_secs(1);
        assert_eq!(gate.active_generation(resumed), None);
        gate.record((0, true), resumed);
        assert_ne!(gate.active_generation(resumed), Some(initial));
    }
}
