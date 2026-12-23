//! Message encryption state and per-account device identity, shared by the store and the UI.
//!
//! The age identity and the contacts a chat is encrypted to are account-scoped and never leave
//! the local store as anything but this structure. Nothing here performs cryptography: the
//! format lives in the `age` crate and the callers hold the active identity in memory.
use std::collections::{BTreeMap, BTreeSet};

/// Longest contact name, in characters.
pub const MAX_NAME: usize = 48;
/// Contacts one account may keep.
pub const MAX_CONTACTS: usize = 64;
/// Chats an account may bind keys to.
pub const MAX_BINDINGS: usize = 512;
/// Names bound to one chat.
pub const MAX_BOUND: usize = 16;
/// Serialized state past this is refused by the store as well.
pub const MAX_STATE_BYTES: usize = 16 * 1024;

/// A peer's age recipient under a name the owner recognizes.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AgeContact {
	pub name: String,
	/// `age1…`; validated by the crypto layer when it is used.
	pub recipient: String,
}

impl AgeContact {
	pub fn is_valid(&self) -> bool {
		!self.name.is_empty()
			&& self.name.chars().count() <= MAX_NAME
			&& !self.name.chars().any(char::is_control)
			&& !self.recipient.is_empty()
			&& self.recipient.len() <= 128
			&& self.recipient.bytes().all(|byte| byte.is_ascii_graphic())
	}
}

/// One account's age identity, contacts and which contacts each chat is encrypted to.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AgeState {
	/// `AGE-SECRET-KEY-1…` of the account's own identity, once generated.
	pub secret: Option<String>,
	pub contacts: Vec<AgeContact>,
	/// Chat ID → contact names, so reopening a chat picks the same recipients again.
	pub bindings: BTreeMap<u64, Vec<String>>,
	/// Chats whose every outgoing message is encrypted without asking: the lock button in the
	/// composer is on. Only chats that still have recipients bound.
	pub auto: BTreeSet<u64>,
}

impl AgeState {
	/// Bounded and well formed. A structurally broken state is dropped rather than repaired.
	pub fn is_valid(&self) -> bool {
		self.secret.as_ref().is_none_or(|secret| {
			!secret.is_empty()
				&& secret.len() <= 128
				&& secret
					.bytes()
					.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
		}) && self.contacts.len() <= MAX_CONTACTS
			&& self.contacts.iter().all(AgeContact::is_valid)
			&& self.bindings.len() <= MAX_BINDINGS
			&& self.bindings.values().all(|names| {
				names.len() <= MAX_BOUND && names.iter().all(|name| self.contact(name).is_some())
			})
			&& self.auto.len() <= MAX_BINDINGS
			&& self.auto.iter().all(|channel| {
				self.bindings
					.get(channel)
					.is_some_and(|names| !names.is_empty())
			})
	}

	/// Whether every message sent in `channel` is encrypted without asking.
	pub fn auto_encrypts(&self, channel: u64) -> bool {
		self.auto.contains(&channel)
	}

	/// Turns automatic encryption for `channel` on or off. Turning it on needs at least one
	/// contact bound to the chat, otherwise every send would fail with nothing to encrypt to.
	pub fn set_auto(&mut self, channel: u64, on: bool) -> bool {
		if !on {
			self.auto.remove(&channel);
			return true;
		}
		if self
			.bindings
			.get(&channel)
			.is_none_or(|names| names.is_empty())
		{
			return false;
		}
		self.auto.insert(channel);
		true
	}

	pub fn contact(&self, name: &str) -> Option<&AgeContact> {
		self.contacts.iter().find(|contact| contact.name == name)
	}

	/// Adds a contact, or replaces the recipient of the contact with that name. Contacts stay
	/// sorted by name so the list is stable between edits.
	pub fn set_contact(&mut self, name: &str, recipient: &str) -> bool {
		if name.is_empty() || name.chars().count() > MAX_NAME || recipient.is_empty() {
			return false;
		}
		let index = self
			.contacts
			.iter()
			.position(|contact| contact.name == name);
		if let Some(index) = index {
			self.contacts[index].recipient = recipient.to_owned();
			return true;
		}
		if self.contacts.len() >= MAX_CONTACTS {
			return false;
		}
		self.contacts.push(AgeContact {
			name: name.to_owned(),
			recipient: recipient.to_owned(),
		});
		self.contacts
			.sort_by(|left, right| left.name.cmp(&right.name));
		true
	}

	/// Drops a contact and its bindings in every chat.
	pub fn remove_contact(&mut self, name: &str) -> bool {
		let Some(index) = self
			.contacts
			.iter()
			.position(|contact| contact.name == name)
		else {
			return false;
		};
		self.contacts.remove(index);
		for names in self.bindings.values_mut() {
			names.retain(|bound| bound != name);
		}
		self.bindings.retain(|_, names| !names.is_empty());
		self.auto
			.retain(|channel| self.bindings.contains_key(channel));
		true
	}

	/// Binds a known contact to a chat, so the encrypt button targets it without asking again.
	pub fn bind(&mut self, channel: u64, name: &str) -> bool {
		if self.contact(name).is_none()
			|| self.bindings.len() >= MAX_BINDINGS && !self.bindings.contains_key(&channel)
		{
			return false;
		}
		let names = self.bindings.entry(channel).or_default();
		if names.iter().any(|bound| bound == name) {
			return true;
		}
		if names.len() >= MAX_BOUND {
			return false;
		}
		names.push(name.to_owned());
		true
	}

	/// Drops one binding, or every binding of the chat when `name` is `None`.
	pub fn unbind(&mut self, channel: u64, name: Option<&str>) -> bool {
		let Some(names) = self.bindings.get_mut(&channel) else {
			return false;
		};
		match name {
			Some(name) => names.retain(|bound| bound != name),
			None => names.clear(),
		}
		if names.is_empty() {
			self.bindings.remove(&channel);
			self.auto.remove(&channel);
		}
		true
	}

	/// The contacts a message in `channel` is encrypted to, in binding order.
	pub fn recipients(&self, channel: u64) -> Vec<&AgeContact> {
		self.bindings
			.get(&channel)
			.into_iter()
			.flatten()
			.filter_map(|name| self.contact(name))
			.collect()
	}
}

/// How the client describes its machine to Discord. `Native` sends what the host reports; the
/// other presets are the recorded desktop metadata of that platform, used per account so two
/// accounts on one machine do not report the same distribution, kernel and desktop session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
	/// Report this machine as it is.
	#[default]
	Native,
	Windows11,
	Windows10,
	Macos15,
}

impl Platform {
	/// Every preset, in the order the settings page lists them.
	pub const ALL: [Self; 4] = [
		Self::Native,
		Self::Windows11,
		Self::Windows10,
		Self::Macos15,
	];

	/// Whether the preset is a recorded desktop platform rather than this host.
	pub fn spoofed(self) -> bool {
		self != Self::Native
	}
}

/// One account's reported device identity: the platform preset, reported locale and timezone.
/// Stored per account, so accounts on one machine stay distinct while each stays stable.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct DeviceProfile {
	pub platform: Platform,
	pub locale: String,
	pub timezone: String,
}

impl DeviceProfile {
	/// Bounded and well formed. Empty locale or timezone means "follow the system".
	pub fn is_valid(&self) -> bool {
		locale_valid(&self.locale) && timezone_valid(&self.timezone)
	}
}

/// A plain BCP 47 tag: a 2–3 letter language, then short alphanumeric subtags.
pub fn locale_valid(tag: &str) -> bool {
	if tag.is_empty() {
		return true;
	}
	let mut parts = tag.split('-');
	let language = parts.next().unwrap_or_default();
	tag.len() <= 35
		&& (2..=3).contains(&language.len())
		&& language.bytes().all(|byte| byte.is_ascii_alphabetic())
		&& parts.all(|part| {
			(1..=8).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
		})
}

/// An IANA zone name such as `Europe/Prague`; empty means the system zone.
pub fn timezone_valid(name: &str) -> bool {
	name.is_empty()
		|| (name.len() <= 64
			&& name.split('/').all(|part| {
				!part.is_empty()
					&& part
						.bytes()
						.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
			}))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn contacts_and_bindings_stay_consistent() {
		let mut state = AgeState::default();
		assert!(state.set_contact("bob", "age1bob"));
		assert!(state.set_contact("alice", "age1alice"));
		assert_eq!(state.contacts[0].name, "alice");
		// Replacing a recipient keeps the binding.
		assert!(state.bind(7, "alice"));
		assert!(state.set_contact("alice", "age1alice2"));
		assert_eq!(state.recipients(7)[0].recipient, "age1alice2");
		// An unknown name is never bound, and a deleted contact loses its bindings.
		assert!(!state.bind(7, "carol"));
		// Automatic encryption needs a bound contact, and follows the bindings out.
		assert!(state.set_auto(7, false));
		assert!(state.set_auto(7, true));
		assert!(state.auto_encrypts(7));
		assert!(!state.set_auto(99, true));
		assert!(state.remove_contact("alice"));
		assert!(state.bindings.is_empty());
		assert!(!state.auto_encrypts(7));
		assert!(state.is_valid());
		// A binding naming a missing contact is not valid state.
		state.bindings.insert(7, vec!["ghost".into()]);
		assert!(!state.is_valid());
	}

	#[test]
	fn profile_text_is_bounded() {
		assert!(locale_valid("ru"));
		assert!(locale_valid("pt-BR"));
		assert!(!locale_valid("C"));
		assert!(!locale_valid("en US"));
		assert!(timezone_valid("Europe/Moscow"));
		assert!(!timezone_valid("Europe/Moscow/../x"));
		assert!(DeviceProfile::default().is_valid());
	}
}
