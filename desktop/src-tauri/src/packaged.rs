//! What differs when this exe runs from the Microsoft Store (MSIX) package. There the registry is
//! private to the package, so "start at sign-in" goes through the startup task in AppxManifest.xml
//! and notifications go out under the package's own app id.

#[cfg(windows)]
mod imp {
    use windows::core::HSTRING;
    use windows::ApplicationModel::{AppInfo, Package, StartupTask, StartupTaskState};

    const TASK: &str = "FlowLinkStartup";

    pub fn is_packaged() -> bool {
        Package::Current().is_ok()
    }

    pub fn app_id() -> Option<String> {
        if !is_packaged() {
            return None;
        }
        Some(AppInfo::Current().ok()?.AppUserModelId().ok()?.to_string())
    }

    /// Waiting for a WinRT call on the UI thread can deadlock, so each one gets its own thread.
    fn off_thread<T: Send + 'static>(f: impl FnOnce() -> windows::core::Result<T> + Send + 'static) -> Result<T, String> {
        match std::thread::spawn(f).join() {
            Ok(result) => result.map_err(|e| e.message()),
            Err(_) => Err("Windows did not answer.".into()),
        }
    }

    fn task() -> windows::core::Result<StartupTask> {
        StartupTask::GetAsync(&HSTRING::from(TASK))?.join()
    }

    fn on(state: StartupTaskState) -> bool {
        state == StartupTaskState::Enabled || state == StartupTaskState::EnabledByPolicy
    }

    pub fn startup_enabled() -> bool {
        off_thread(|| Ok(on(task()?.State()?))).unwrap_or(false)
    }

    pub fn set_startup(enable: bool) -> Result<(), String> {
        let state = off_thread(move || {
            let task = task()?;
            if enable {
                task.RequestEnableAsync()?.join()
            } else {
                task.Disable()?;
                task.State()
            }
        })?;
        if enable && !on(state) {
            return Err("Windows has this turned off. Turn FlowLink on in Settings > Apps > Startup.".into());
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn is_packaged() -> bool {
        false
    }
    pub fn startup_enabled() -> bool {
        false
    }
    pub fn set_startup(_enable: bool) -> Result<(), String> {
        Ok(())
    }
}

pub use imp::*;
