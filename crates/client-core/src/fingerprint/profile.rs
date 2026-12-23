//! Per-account reported device identity: which desktop platform, locale and timezone the client
//! claims to be, so accounts on one machine do not share a distribution, kernel, desktop
//! session, locale and timezone fingerprint.
//!
//! The values are the recorded desktop metadata of each platform (unofficial): the same shapes
//! [`super`] reads from the host, only from another platform. `Native` keeps the host identity,
//! which is what every account reported before presets existed.
use model::privacy::{DeviceProfile, Platform};
use std::sync::RwLock;

/// One preset resolved to the exact strings a platform reports.
pub(super) struct Preset {
	pub os_name: &'static str,
	/// Platform token inside the user agent string.
	pub platform_token: &'static str,
	/// `client_version`, the desktop host version of that platform.
	pub desktop_version: &'static str,
	/// Electron's `process.getSystemVersion()`.
	pub os_version: &'static str,
	/// `os_sdk_version`: the build number on Windows, the Darwin major on macOS.
	pub os_sdk: Option<&'static str>,
	/// Windows update build revision.
	pub build_revision: Option<&'static str>,
	pub arch: &'static str,
	/// `sec-ch-ua-platform` value, quoted by the caller.
	pub platform_hint: &'static str,
	/// Whether the platform's verification engine is WebKit rather than Chromium.
	pub webkit: bool,
	/// The TLS/HTTP2 handshake platform, so the handshake agrees with the user agent.
	pub tls_platform: TlsPlatform,
}

/// The handshake platforms the transport can present, named without its dependency type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum TlsPlatform {
	Windows,
	MacOs,
}

/// The reported strings for this preset, or `None` for the host's own identity.
pub(super) fn preset_for(platform: Platform) -> Option<Preset> {
	Some(match platform {
		Platform::Native => return None,
		Platform::Windows11 => Preset {
			os_name: "Windows",
			platform_token: "Windows NT 10.0; Win64; x64",
			desktop_version: "1.0.9269",
			os_version: "10.0.22631",
			os_sdk: Some("22631"),
			build_revision: Some("3155"),
			arch: "x64",
			platform_hint: "Windows",
			webkit: false,
			tls_platform: TlsPlatform::Windows,
		},
		Platform::Windows10 => Preset {
			os_name: "Windows",
			platform_token: "Windows NT 10.0; Win64; x64",
			desktop_version: "1.0.9269",
			os_version: "10.0.19045",
			os_sdk: Some("19045"),
			build_revision: Some("4291"),
			arch: "x64",
			platform_hint: "Windows",
			webkit: false,
			tls_platform: TlsPlatform::Windows,
		},
		Platform::Macos15 => Preset {
			os_name: "Mac OS X",
			platform_token: "Macintosh; Intel Mac OS X 10_15_7",
			desktop_version: "0.0.423",
			os_version: "15.3.1",
			os_sdk: Some("24"),
			build_revision: None,
			arch: "arm64",
			platform_hint: "macOS",
			webkit: true,
			tls_platform: TlsPlatform::MacOs,
		},
	})
}

/// The active account's reported identity with its locale and timezone resolved.
pub(super) struct Active {
	pub preset: Preset,
	/// `None` follows the host locale, as without a profile.
	pub locale: Option<String>,
	pub timezone: Option<String>,
}

static ACTIVE: RwLock<Option<Active>> = RwLock::new(None);

/// Applies a profile to every transport, or returns to the host identity for `Native`.
/// Unknown text in the stored profile falls back to the host locale and timezone.
pub fn activate(profile: &DeviceProfile) {
	let active = preset_for(profile.platform).map(|preset| Active {
		preset,
		locale: (!profile.locale.is_empty()).then(|| profile.locale.clone()),
		timezone: (!profile.timezone.is_empty()).then(|| profile.timezone.clone()),
	});
	if let Ok(mut slot) = ACTIVE.write() {
		*slot = active;
	}
}

/// Whether an account's profile is applied. Used by tests and the settings page.
pub fn active_platform() -> Option<Platform> {
	ACTIVE
		.read()
		.ok()
		.and_then(|slot| slot.as_ref().map(|active| active.preset.platform()))
}

impl Preset {
	/// The model preset this came from, for the settings page.
	pub(super) fn platform(&self) -> Platform {
		match self.tls_platform {
			TlsPlatform::Windows if self.os_version == "10.0.19045" => Platform::Windows10,
			TlsPlatform::Windows => Platform::Windows11,
			TlsPlatform::MacOs => Platform::Macos15,
		}
	}
}

/// Runs `read` with the active preset, or `None` for the host identity.
pub(super) fn with_preset<T>(read: impl FnOnce(&Preset) -> T) -> Option<T> {
	ACTIVE
		.read()
		.ok()?
		.as_ref()
		.map(|active| read(&active.preset))
}

/// The active profile's locale, when it overrides the host's.
pub(super) fn locale() -> Option<String> {
	ACTIVE.read().ok()?.as_ref()?.locale.clone()
}

/// The active profile's timezone, when it overrides the host's.
pub(super) fn timezone() -> Option<String> {
	ACTIVE.read().ok()?.as_ref()?.timezone.clone()
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn presets_are_recorded_desktop_shapes_and_native_clears() {
		assert!(preset_for(Platform::Native).is_none());
		for platform in [Platform::Windows11, Platform::Windows10, Platform::Macos15] {
			let preset = preset_for(platform).expect("a preset");
			assert!(preset.os_version.starts_with("10.0.") || platform == Platform::Macos15);
			assert!(!preset.platform_token.is_empty());
			assert!(!preset.desktop_version.is_empty());
			assert_eq!(preset.platform(), platform);
		}
		let profile = DeviceProfile {
			platform: Platform::Macos15,
			locale: "en-GB".into(),
			timezone: "Europe/Berlin".into(),
		};
		activate(&profile);
		assert_eq!(active_platform(), Some(Platform::Macos15));
		assert_eq!(locale().as_deref(), Some("en-GB"));
		assert!(with_preset(|preset| preset.webkit).unwrap());
		// An empty locale keeps the host's.
		activate(&DeviceProfile {
			platform: Platform::Windows11,
			..DeviceProfile::default()
		});
		assert!(locale().is_none());
		assert_eq!(active_platform(), Some(Platform::Windows11));
		activate(&DeviceProfile::default());
		assert_eq!(active_platform(), None);
	}
}
