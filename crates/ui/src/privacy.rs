//! age-encrypted messages and the per-account reported device identity.
//!
//! The account's age identity and its contacts live in the local store; this module mirrors
//! them in memory, encrypts the composer draft to the contacts bound to the open chat, and
//! decrypts incoming armoured age blocks while they are shown.
use crate::{design, dialog, i18n, icons};
use client_core::State;
use model::privacy::{AgeState, DeviceProfile, Platform};
use std::{
	borrow::Cow,
	collections::HashMap,
	sync::{
		Mutex, OnceLock, RwLock,
		atomic::{AtomicBool, Ordering},
	},
};

/// The armor header both this client and privicord write.
pub const ARMOR_BEGIN: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
/// Decrypted bodies kept in memory before the cache is dropped whole.
const MAX_CACHED: usize = 512;

/// The active account's identity, parsed once per account switch.
static IDENTITY: RwLock<Option<age::Identity>> = RwLock::new(None);
/// Settings > Privacy: show the plaintext of armoured messages while they are displayed.
static AUTO_DECRYPT: AtomicBool = AtomicBool::new(true);

/// Message id and content hash to the plaintext this account read, or `None` when the block is
/// not for this identity.
type Cache = HashMap<(u64, u64), Option<String>>;

fn cache() -> &'static Mutex<Cache> {
	static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
	CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Applies the account's identity (or clears it on logout) and forgets decrypted bodies.
pub fn set_identity(secret: Option<&str>) {
	let parsed = secret.and_then(|secret| age::Identity::parse(secret).ok());
	if let Ok(mut slot) = IDENTITY.write() {
		*slot = parsed;
	}
	if let Ok(mut cache) = cache().lock() {
		cache.clear();
	}
}

pub fn set_auto_decrypt(on: bool) {
	AUTO_DECRYPT.store(on, Ordering::Relaxed);
}

/// The message body as shown: an armoured age block this account's identity opens is replaced
/// by its plaintext. Anything else, including a block encrypted to someone else, is shown as
/// it arrived.
pub fn display(id: model::Id, content: &str) -> Cow<'_, str> {
	if !AUTO_DECRYPT.load(Ordering::Relaxed) || !content.contains(ARMOR_BEGIN) {
		return Cow::Borrowed(content);
	}
	let key = (id.0, hash(content));
	if let Ok(cache) = cache().lock()
		&& let Some(cached) = cache.get(&key)
	{
		return match cached {
			Some(text) => Cow::Owned(text.clone()),
			None => Cow::Borrowed(content),
		};
	}
	let opened = decrypt_armored(content);
	if let Ok(mut cache) = cache().lock() {
		if cache.len() >= MAX_CACHED {
			cache.clear();
		}
		cache.insert(key, opened.clone());
	}
	match opened {
		Some(text) => Cow::Owned(text),
		None => Cow::Borrowed(content),
	}
}

/// Decrypts the first armoured block in `content`, or `None` when this account cannot open it.
pub fn decrypt_armored(content: &str) -> Option<String> {
	let identity = IDENTITY.read().ok()?.clone()?;
	let file = age::dearmor(content)?.ok()?;
	let plain = age::decrypt(&file, std::slice::from_ref(&identity)).ok()?;
	String::from_utf8(plain).ok()
}

fn hash(content: &str) -> u64 {
	use std::hash::{Hash, Hasher};
	let mut hasher = std::collections::hash_map::DefaultHasher::new();
	content.hash(&mut hasher);
	hasher.finish()
}

/// The account's encryption settings, contacts and device profile as this session holds them.
#[derive(Default)]
pub(super) struct Privacy {
	/// The account this state was loaded for.
	account: Option<model::Id>,
	state: AgeState,
	pub loaded: bool,
	/// The owner changed something that the store still has to write.
	pub state_changed: bool,
	pub profile: DeviceProfile,
	pub profile_changed: bool,
	pub decrypt_incoming: bool,
	/// Encrypting while the composer holds no recipients for the chat.
	dialog_channel: Option<model::Id>,
	status: String,
	new_name: String,
	new_recipient: String,
	/// Plaintext of an identity just generated, shown once so it can be backed up.
	revealed_secret: bool,
}

impl Privacy {
	/// Takes the account's loaded state. A state whose identity does not parse is kept but the
	/// page says so, so a damaged key never silently looks like no key.
	pub fn adopt(
		&mut self,
		account: model::Id,
		state: AgeState,
		profile: DeviceProfile,
		decrypt_incoming: bool,
	) {
		let broken = state
			.secret
			.as_ref()
			.is_some_and(|secret| age::Identity::parse(secret).is_err());
		set_identity(state.secret.as_deref().filter(|_| !broken));
		set_auto_decrypt(decrypt_incoming);
		self.decrypt_incoming = decrypt_incoming;
		self.status = if broken {
			i18n::translate("privacy-status-identity-damaged")
		} else {
			String::new()
		};
		self.state = state;
		self.profile = profile;
		self.state_changed = false;
		self.profile_changed = false;
		self.loaded = true;
		self.account = Some(account);
		self.dialog_channel = None;
	}

	/// The account whose privacy state is loaded, if any.
	pub fn account(&self) -> Option<model::Id> {
		self.account
	}

	/// Clears everything on logout or account switch.
	pub fn reset(&mut self) {
		set_identity(None);
		*self = Self {
			decrypt_incoming: self.decrypt_incoming,
			..Self::default()
		};
	}

	/// Whether incoming age blocks are decrypted while they are shown.
	pub fn decrypt_incoming(&self) -> bool {
		self.decrypt_incoming
	}

	/// Applies the on-the-fly decryption preference from saved device preferences.
	pub fn set_decrypt_incoming(&mut self, on: bool) {
		self.decrypt_incoming = on;
		set_auto_decrypt(on);
	}

	/// The account's own `age1…` recipient, when an identity exists.
	pub fn own_recipient(&self) -> Option<String> {
		let secret = self.state.secret.as_deref()?;
		Some(age::Identity::parse(secret).ok()?.recipient().encoded())
	}

	pub fn state(&self) -> &AgeState {
		&self.state
	}

	/// Whether every message sent in `channel` is encrypted without asking.
	pub fn auto_encrypts(&self, channel: model::Id) -> bool {
		self.state.auto_encrypts(channel.0)
	}

	/// The lock in the composer row. On a chat with a bound contact it is a switch: on encrypts
	/// every message sent there, off returns to plain sends. Without one the picker opens first,
	/// because there is nothing to encrypt to yet; a right click always opens it.
	pub fn composer_button(&mut self, ui: &mut egui::Ui, channel: model::Id, can_send: bool) {
		let active = self.auto_encrypts(channel);
		let label = i18n::translate(if active {
			"privacy-auto-encrypt-on-tooltip"
		} else {
			"privacy-auto-encrypt-off-tooltip"
		});
		let response = ui
			.add_enabled_ui(can_send, |ui| {
				icons::toggle(ui, icons::Icon::Lock, 28.0, active, &label)
			})
			.inner;
		if response.clicked() {
			self.toggle_auto(channel);
		} else if response.secondary_clicked() {
			self.dialog_channel = Some(channel);
			self.status.clear();
		}
	}

	/// Switches automatic encryption for `channel`, asking for contacts first when it is on its
	/// way on and the chat has none bound.
	fn toggle_auto(&mut self, channel: model::Id) {
		if self.auto_encrypts(channel) {
			self.state.set_auto(channel.0, false);
			self.status.clear();
			self.state_changed = true;
			return;
		}
		if self.state.recipients(channel.0).is_empty() {
			self.dialog_channel = Some(channel);
			self.status = i18n::translate("privacy-status-no-recipients");
			return;
		}
		self.state.set_auto(channel.0, true);
		self.status.clear();
		self.state_changed = true;
	}

	/// Encrypts the outgoing draft of `channel` when the chat is in automatic mode. Returns
	/// `false` with a status set when encryption was due but failed, so the caller never sends
	/// the plaintext instead. An empty draft, a message that is already armoured, and a chat
	/// without automatic encryption pass through.
	pub fn seal_outgoing(&mut self, state: &mut State, channel: model::Id) -> bool {
		if !self.auto_encrypts(channel) {
			return true;
		}
		let draft = state.drafts.get(&channel).map_or("", String::as_str);
		if draft.trim().is_empty() || age::contains_armor(draft) {
			return true;
		}
		self.encrypt_draft(state, channel)
	}

	/// The last status line, for a toast when an outgoing message could not be encrypted.
	pub fn status(&self) -> String {
		self.status.clone()
	}

	/// The names this chat's messages are encrypted to, in binding order.
	pub fn recipient_names(&self, channel: model::Id) -> Vec<String> {
		self.state
			.recipients(channel.0)
			.into_iter()
			.map(|contact| contact.name.clone())
			.collect()
	}

	/// The strip above the composer while a chat is in automatic mode: what the next message
	/// will be encrypted to, and a way into the picker.
	pub fn banner(&mut self, ui: &mut egui::Ui, channel: model::Id) {
		let names = self.recipient_names(channel).join(", ");
		let colors = design::palette(ui);
		ui.horizontal(|ui| {
			icons::inline(ui, icons::Icon::Lock, 14.0, colors.accent);
			ui.label(
				design::medium(
					ui,
					crate::i18n::translate_args("privacy-banner-encrypted", &[("names", &names)]),
					12.0,
				)
				.color(colors.accent),
			);
			if design::button(
				ui,
				&i18n::translate("privacy-banner-configure"),
				design::ButtonKind::Neutral,
			)
			.clicked()
			{
				self.dialog_channel = Some(channel);
			}
		});
	}

	/// The encrypt dialog for `self.dialog_channel`. Returns the channel whose draft was
	/// replaced by an armoured age block and is ready to send.
	pub fn encrypt_dialog(&mut self, ctx: &egui::Context, state: &mut State) -> Option<model::Id> {
		let channel = self.dialog_channel?;
		let title = i18n::translate("privacy-encrypt-dialog-title");
		let subtitle = state
			.channels
			.iter()
			.find(|candidate| candidate.id == channel)
			.map(|channel| channel.name.clone())
			.unwrap_or_default();
		let mut send = false;
		let mut close = false;
		let mut toggle: Option<String> = None;
		let mut add = false;
		let mut auto_toggle: Option<bool> = None;
		let response = dialog::Dialog::new(("privacy-encrypt", channel.0), title)
			.subtitle(subtitle)
			.icon(icons::Icon::Lock)
			.width(480.0)
			.show(ctx, |d| {
				d.scroll(200.0, |ui| {
					let mut auto = self.state.auto_encrypts(channel.0);
					if design::switch(
						ui,
						"privacy-auto-encrypt-switch",
						Some("privacy-auto-encrypt-switch-description"),
						&mut auto,
					)
					.changed()
					{
						auto_toggle = Some(auto);
					}
					ui.add_space(8.0);
					ui.label(design::eyebrow(
						ui,
						i18n::translate("privacy-encrypt-dialog-contacts"),
						design::palette(ui).muted,
					));
					if self.state.contacts.is_empty() {
						design::hint(ui, &i18n::translate("privacy-no-contacts-yet"));
					}
					for contact in &self.state.contacts {
						let bound =
							self.state.bindings.get(&channel.0).is_some_and(|names| {
								names.iter().any(|name| name == &contact.name)
							});
						let label = format!("{} · {}", contact.name, short_key(&contact.recipient));
						if design::radio_row(ui, bound, &label, None).clicked() {
							toggle = Some(contact.name.clone());
						}
					}
					ui.add_space(8.0);
					ui.horizontal(|ui| {
						design::input(
							ui,
							egui::TextEdit::singleline(&mut self.new_name)
								.hint_text(i18n::translate("privacy-contact-name")),
						);
						design::input(
							ui,
							egui::TextEdit::singleline(&mut self.new_recipient)
								.hint_text(i18n::translate("privacy-contact-key")),
						);
						if design::button(
							ui,
							&i18n::translate("privacy-add-contact"),
							design::ButtonKind::Outline,
						)
						.clicked()
						{
							add = true;
						}
					});
					if !self.status.is_empty() {
						design::hint(ui, &self.status);
					}
				});
				d.footer(|ui| {
					if design::button(
						ui,
						&i18n::translate("privacy-encrypt-and-send"),
						design::ButtonKind::Primary,
					)
					.clicked()
					{
						send = true;
					}
					if design::button(
						ui,
						&i18n::translate("privacy-cancel"),
						design::ButtonKind::Neutral,
					)
					.clicked()
					{
						close = true;
					}
				});
				if let Some(name) = toggle {
					if self
						.state
						.bindings
						.get(&channel.0)
						.is_some_and(|names| names.iter().any(|bound| bound == &name))
					{
						self.state.unbind(channel.0, Some(&name));
					} else if !self.state.bind(channel.0, &name) {
						self.status = i18n::translate("privacy-status-too-many-bindings");
					}
					self.state_changed = true;
				}
				if add && self.add_contact() {
					self.state_changed = true;
				}
				if let Some(on) = auto_toggle {
					if on && !self.state.set_auto(channel.0, on) {
						self.status = i18n::translate("privacy-status-no-recipients");
					}
					self.state_changed = true;
				}
				if send && self.encrypt_draft(state, channel) {
					self.dialog_channel = None;
					return Some(channel);
				}
				None
			});
		if let Some(channel) = response.inner {
			return Some(channel);
		}
		if response.close || close {
			self.dialog_channel = None;
			self.status.clear();
		}
		None
	}

	/// Encrypts the open chat's draft to its bound contacts (and this account's own key, so the
	/// sent message can be read back), replacing the draft with the armoured block.
	fn encrypt_draft(&mut self, state: &mut State, channel: model::Id) -> bool {
		let draft = state.drafts.get(&channel).cloned().unwrap_or_default();
		if draft.trim().is_empty() {
			self.status = i18n::translate("privacy-status-nothing-to-encrypt");
			return false;
		}
		let recipients = self.state.recipients(channel.0);
		if recipients.is_empty() {
			self.status = i18n::translate("privacy-status-no-recipients");
			return false;
		}
		let mut keys = Vec::with_capacity(recipients.len() + 1);
		for contact in &recipients {
			match age::Recipient::parse(&contact.recipient) {
				Ok(key) => keys.push(key),
				Err(_) => {
					self.status = format!(
						"{}: {}",
						i18n::translate("privacy-status-invalid-recipient"),
						contact.name
					);
					return false;
				}
			}
		}
		if let Some(secret) = self.state.secret.as_deref()
			&& let Ok(identity) = age::Identity::parse(secret)
		{
			let own = identity.recipient();
			if !keys.contains(&own) {
				keys.push(own);
			}
		}
		let file = match age::encrypt(draft.as_bytes(), &keys) {
			Ok(file) => file,
			Err(error) => {
				self.status = error.to_string();
				return false;
			}
		};
		let armored = age::armor(&file);
		let limit = state.content_limit();
		if armored.chars().count() > limit {
			self.status = i18n::translate("privacy-status-too-long");
			return false;
		}
		state.drafts.insert(channel, armored);
		self.status.clear();
		true
	}

	/// Adds the contact typed into the name and key fields, reporting why it was refused.
	fn add_contact(&mut self) -> bool {
		let name = self.new_name.trim().to_owned();
		let recipient = self.new_recipient.trim().to_owned();
		if name.is_empty() || recipient.is_empty() {
			self.status = i18n::translate("privacy-status-name-and-key");
			return false;
		}
		if age::Recipient::parse(&recipient).is_err() {
			self.status = i18n::translate("privacy-status-invalid-recipient");
			return false;
		}
		if !self.state.set_contact(&name, &recipient) {
			self.status = i18n::translate("privacy-status-contacts-full");
			return false;
		}
		self.new_name.clear();
		self.new_recipient.clear();
		self.status.clear();
		true
	}

	/// Settings > Privacy: identity, contacts and the account's reported device profile.
	pub fn settings_page(&mut self, ui: &mut egui::Ui) {
		let mut state_changed = self.state_changed;
		let mut profile_changed = self.profile_changed;
		let mut rewrite_identity = false;
		design::group(ui, &i18n::translate("privacy-age-group"), |ui| {
			if let Some(recipient) = self.own_recipient() {
				ui.label(design::eyebrow(
					ui,
					i18n::translate("privacy-own-key"),
					design::palette(ui).muted,
				));
				ui.add(
					egui::Label::new(design::medium(ui, recipient.clone(), 13.0).monospace())
						.wrap(),
				);
				ui.horizontal(|ui| {
					if design::button(
						ui,
						&i18n::translate("privacy-copy-key"),
						design::ButtonKind::Outline,
					)
					.clicked()
					{
						ui.ctx().copy_text(recipient.clone());
					}
					if self.revealed_secret {
						if design::button(
							ui,
							&i18n::translate("privacy-copy-secret"),
							design::ButtonKind::Outline,
						)
						.clicked()
							&& let Some(secret) = self.state.secret.clone()
						{
							ui.ctx().copy_text(secret);
						}
					} else if design::button(
						ui,
						&i18n::translate("privacy-show-secret"),
						design::ButtonKind::Outline,
					)
					.clicked()
					{
						self.revealed_secret = true;
					}
					if design::button(
						ui,
						&i18n::translate("privacy-regenerate"),
						design::ButtonKind::Outline,
					)
					.clicked()
					{
						rewrite_identity = true;
					}
				});
				if self.revealed_secret
					&& let Some(secret) = &self.state.secret
				{
					ui.add(
						egui::Label::new(design::medium(ui, secret.clone(), 13.0).monospace())
							.wrap(),
					);
					design::hint(ui, &i18n::translate("privacy-secret-hint"));
				}
			} else if design::button(
				ui,
				&i18n::translate("privacy-generate-identity"),
				design::ButtonKind::Primary,
			)
			.clicked()
			{
				rewrite_identity = true;
			}
			design::switch(
				ui,
				"privacy-decrypt-incoming",
				Some("privacy-decrypt-incoming-description"),
				&mut self.decrypt_incoming,
			);
		});
		if rewrite_identity {
			match age::Identity::generate() {
				Ok(identity) => {
					self.state.secret = Some(identity.encoded());
					self.revealed_secret = false;
					set_identity(self.state.secret.as_deref());
					self.status = i18n::translate("privacy-status-identity-created");
					self.state_changed = true;
					state_changed = true;
				}
				Err(error) => self.status = error.to_string(),
			}
		}
		set_auto_decrypt(self.decrypt_incoming);

		design::group(ui, &i18n::translate("privacy-contacts-group"), |ui| {
			if self.state.contacts.is_empty() {
				design::hint(ui, &i18n::translate("privacy-no-contacts-yet"));
			}
			let mut remove = None;
			for contact in &self.state.contacts {
				design::row(
					ui,
					&contact.name,
					Some(&short_key(&contact.recipient)),
					|ui| {
						if design::button(
							ui,
							&i18n::translate("privacy-remove-contact"),
							design::ButtonKind::Outline,
						)
						.clicked()
						{
							remove = Some(contact.name.clone());
						}
					},
				);
			}
			ui.add_space(6.0);
			ui.horizontal(|ui| {
				design::input(
					ui,
					egui::TextEdit::singleline(&mut self.new_name)
						.hint_text(i18n::translate("privacy-contact-name")),
				);
				design::input(
					ui,
					egui::TextEdit::singleline(&mut self.new_recipient)
						.hint_text(i18n::translate("privacy-contact-key")),
				);
				if design::button(
					ui,
					&i18n::translate("privacy-add-contact"),
					design::ButtonKind::Outline,
				)
				.clicked()
					&& self.add_contact()
				{
					state_changed = true;
				}
			});
			if let Some(name) = remove
				&& self.state.remove_contact(&name)
			{
				state_changed = true;
			}
			if !self.status.is_empty() {
				design::hint(ui, &self.status);
			}
		});

		design::group(ui, &i18n::translate("privacy-device-group"), |ui| {
			design::hint(ui, &i18n::translate("privacy-device-hint"));
			let mut platform = self.profile.platform;
			let current = platform_label(platform);
			design::row(
				ui,
				&i18n::translate("privacy-device-platform"),
				Some(&i18n::translate("privacy-device-platform-description")),
				|ui| {
					design::Select::from_id_salt("privacy-device-platform")
						.selected_text(current)
						.width(ui.available_width().min(220.0))
						.show_ui(ui, |ui| {
							for candidate in Platform::ALL {
								ui.selectable_value(
									&mut platform,
									candidate,
									platform_label(candidate),
								);
							}
						});
				},
			);
			if platform != self.profile.platform {
				self.profile.platform = platform;
				profile_changed = true;
			}
			design::row(
				ui,
				&i18n::translate("privacy-device-locale"),
				Some(&i18n::translate("privacy-device-locale-description")),
				|ui| {
					let response = design::input(
						ui,
						egui::TextEdit::singleline(&mut self.profile.locale).hint_text("en-US"),
					);
					if response.changed() {
						profile_changed = true;
					}
				},
			);
			design::row(
				ui,
				&i18n::translate("privacy-device-timezone"),
				Some(&i18n::translate("privacy-device-timezone-description")),
				|ui| {
					let response = design::input(
						ui,
						egui::TextEdit::singleline(&mut self.profile.timezone).hint_text("UTC"),
					);
					if response.changed() {
						profile_changed = true;
					}
				},
			);
			if !self.profile.is_valid() {
				design::hint(ui, &i18n::translate("privacy-device-invalid"));
				profile_changed = self.profile_changed;
			}
		});
		self.state_changed = state_changed;
		self.profile_changed = profile_changed;
	}
}

/// Shortens a recipient for lists: the first and last groups, with an ellipsis between.
fn short_key(key: &str) -> String {
	if key.chars().count() <= 24 {
		return key.to_owned();
	}
	let head: String = key.chars().take(12).collect();
	let tail: String = key
		.chars()
		.rev()
		.take(8)
		.collect::<String>()
		.chars()
		.rev()
		.collect();
	format!("{head}…{tail}")
}

fn platform_label(platform: Platform) -> String {
	match platform {
		Platform::Native => i18n::translate("privacy-device-native"),
		Platform::Windows11 => "Windows 11".to_owned(),
		Platform::Windows10 => "Windows 10".to_owned(),
		Platform::Macos15 => "macOS 15".to_owned(),
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The identity and the decryption switch are process-wide, so these tests take turns.
	static SERIAL: Mutex<()> = Mutex::new(());

	/// A chat with the lock on encrypts the draft before it is sent; a chat without it leaves
	/// the text alone, and a failure leaves nothing to send in plaintext by accident.
	#[test]
	fn automatic_mode_encrypts_outgoing_text_and_never_leaves_it_plain() {
		let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
		let identity = age::Identity::generate().unwrap();
		let mut state = State::default();
		let channel = model::Id(5);
		let mut privacy = Privacy::default();
		let mut age_state = AgeState::default();
		age_state.secret = Some(identity.encoded());
		age_state.set_contact("bob", &identity.recipient().encoded());
		age_state.bind(channel.0, "bob");
		age_state.set_auto(channel.0, true);
		privacy.adopt(model::Id(1), age_state, DeviceProfile::default(), true);
		state.drafts.insert(channel, "hello bob".into());
		assert!(privacy.seal_outgoing(&mut state, channel));
		let sealed = state.drafts.get(&channel).cloned().unwrap();
		assert!(age::contains_armor(&sealed));
		assert_eq!(decrypt_armored(&sealed).as_deref(), Some("hello bob"));
		// Sealing again is a no-op: an armoured draft is not encrypted twice.
		assert!(privacy.seal_outgoing(&mut state, channel));
		assert_eq!(state.drafts.get(&channel).cloned().unwrap(), sealed);
		// Without automatic mode the draft is sent as typed.
		privacy.state.set_auto(channel.0, false);
		state.drafts.insert(channel, "plain text".into());
		assert!(privacy.seal_outgoing(&mut state, channel));
		assert_eq!(
			state.drafts.get(&channel).map(String::as_str),
			Some("plain text")
		);
		// With the mode on but a contact whose key no longer parses, sealing fails and the
		// draft stays as typed for the caller to refuse rather than send.
		privacy.state.set_auto(channel.0, true);
		privacy.state.set_contact("bob", "age1broken");
		state.drafts.insert(channel, "still plain".into());
		assert!(!privacy.seal_outgoing(&mut state, channel));
		assert_eq!(
			state.drafts.get(&channel).map(String::as_str),
			Some("still plain")
		);
		assert!(!privacy.status().is_empty());
		// A chat left without contacts cannot be put into automatic mode at all.
		privacy.state.remove_contact("bob");
		assert!(!privacy.state.set_auto(channel.0, true));
	}
	#[test]
	fn armored_messages_round_trip_through_the_display_hook() {
		let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
		let identity = age::Identity::generate().unwrap();
		set_identity(Some(&identity.encoded()));
		set_auto_decrypt(true);
		let armored = age::armor(&age::encrypt(b"secret text", &[identity.recipient()]).unwrap());
		let message = armored.clone();
		assert_eq!(display(model::Id(7), &message), "secret text");
		// A plain message is untouched and a block for someone else stays as it arrived.
		assert_eq!(display(model::Id(8), "hello"), "hello");
		let other = age::Identity::generate().unwrap();
		let foreign = age::armor(&age::encrypt(b"for them", &[other.recipient()]).unwrap());
		assert_eq!(display(model::Id(9), &foreign), foreign.as_str());
		// With decryption off the block is shown as it arrived.
		set_auto_decrypt(false);
		assert_eq!(display(model::Id(10), &armored), armored.as_str());
		set_auto_decrypt(true);
		// Clearing the identity forgets the cache and stops decrypting.
		set_identity(None);
		assert_eq!(display(model::Id(11), &armored), armored.as_str());
	}
}
