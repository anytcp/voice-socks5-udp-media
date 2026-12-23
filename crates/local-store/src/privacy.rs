//! Per-account message encryption state and reported device identity.
use super::{LocalStore, Result, StoreError};
use model::{
	Id,
	privacy::{AgeState, DeviceProfile},
};
use rusqlite::{OptionalExtension, params};

impl LocalStore {
	/// The account's age identity, contacts and per-chat bindings; empty when it never
	/// generated one. A row that no longer fits the current shape reads as incompatible
	/// rather than disappearing, so the owner sees why nothing decrypts.
	pub fn age_state(&self, account: Id) -> Result<AgeState> {
		let value: Option<Option<String>> = self.0.query_row(
			"SELECT CASE WHEN typeof(value)='text' AND length(CAST(value AS BLOB))<=16384 THEN value ELSE NULL END FROM age_states WHERE account=?1",
			[account.to_string()], |row| row.get(0)).optional()?;
		let state = match value {
			None => AgeState::default(),
			Some(None) => return Err(StoreError::Incompatible),
			Some(Some(value)) => {
				serde_json::from_str::<AgeState>(&value).map_err(|_| StoreError::Incompatible)?
			}
		};
		if !state.is_valid() {
			return Err(StoreError::Incompatible);
		}
		Ok(state)
	}

	pub fn save_age_state(&self, account: Id, state: &AgeState) -> Result<()> {
		if !state.is_valid() {
			return Err(StoreError::Capacity);
		}
		let value = serde_json::to_string(state).map_err(|_| StoreError::Incompatible)?;
		if value.len() > model::privacy::MAX_STATE_BYTES {
			return Err(StoreError::Capacity);
		}
		self.0.execute(
			"INSERT INTO age_states(account,value) VALUES(?1,?2) ON CONFLICT(account) DO UPDATE SET value=excluded.value",
			params![account.to_string(), value],
		)?;
		Ok(())
	}

	/// The account's reported device identity; the host's own when it never set one.
	pub fn device_profile(&self, account: Id) -> Result<DeviceProfile> {
		let value: Option<String> = self
			.0
			.query_row(
				"SELECT CASE WHEN typeof(value)='text' AND length(CAST(value AS BLOB))<=2048 THEN value ELSE NULL END FROM device_profiles WHERE account=?1",
				[account.to_string()],
				|row| row.get(0),
			)
			.optional()?
			.flatten();
		let Some(value) = value else {
			return Ok(DeviceProfile::default());
		};
		let profile: DeviceProfile =
			serde_json::from_str(&value).map_err(|_| StoreError::Incompatible)?;
		if !profile.is_valid() {
			return Err(StoreError::Incompatible);
		}
		Ok(profile)
	}

	pub fn save_device_profile(&self, account: Id, profile: &DeviceProfile) -> Result<()> {
		if !profile.is_valid() {
			return Err(StoreError::Capacity);
		}
		if *profile == DeviceProfile::default() {
			self.0.execute(
				"DELETE FROM device_profiles WHERE account=?1",
				[account.to_string()],
			)?;
			return Ok(());
		}
		let value = serde_json::to_string(profile).map_err(|_| StoreError::Incompatible)?;
		self.0.execute(
			"INSERT INTO device_profiles(account,value) VALUES(?1,?2) ON CONFLICT(account) DO UPDATE SET value=excluded.value",
			params![account.to_string(), value],
		)?;
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn state_is_per_account_bounded_and_removed_with_the_account() {
		let mut store =
			LocalStore::initialize(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
		assert_eq!(store.age_state(Id(1)).unwrap(), AgeState::default());
		let mut state = AgeState::default();
		state.secret = Some("AGE-SECRET-KEY-1TEST".into());
		state.set_contact("bob", "age1bob");
		state.bind(9, "bob");
		store.save_age_state(Id(1), &state).unwrap();
		assert_eq!(store.age_state(Id(1)).unwrap(), state);
		assert_eq!(store.age_state(Id(2)).unwrap(), AgeState::default());
		let mut broken = state.clone();
		broken.bindings.insert(9, vec!["ghost".into()]);
		assert!(store.save_age_state(Id(1), &broken).is_err());

		let profile = DeviceProfile {
			platform: model::privacy::Platform::Windows11,
			locale: "en-US".into(),
			timezone: "Europe/Berlin".into(),
		};
		store.save_device_profile(Id(1), &profile).unwrap();
		assert_eq!(store.device_profile(Id(1)).unwrap(), profile);
		assert_eq!(
			store.device_profile(Id(2)).unwrap(),
			DeviceProfile::default()
		);

		store.forget_account(Id(1)).unwrap();
		assert_eq!(store.age_state(Id(1)).unwrap(), AgeState::default());
		assert_eq!(
			store.device_profile(Id(1)).unwrap(),
			DeviceProfile::default()
		);

		// Clearing the profile deletes the row rather than storing the default.
		store.save_device_profile(Id(2), &profile).unwrap();
		store
			.save_device_profile(Id(2), &DeviceProfile::default())
			.unwrap();
		let rows: i64 = store
			.0
			.query_row("SELECT count(*) FROM device_profiles", [], |row| row.get(0))
			.unwrap();
		assert_eq!(rows, 0);
	}
}
