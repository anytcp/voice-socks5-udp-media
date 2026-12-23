//! The age file format v1 (<https://age-encryption.org/v1>) with X25519 recipients and the strict
//! PEM ASCII armor, sized for chat messages.
//!
//! Only what a chat client needs is here: encrypt to one or more `age1…` recipients, decrypt with
//! an `AGE-SECRET-KEY-1…` identity, and wrap the result in the same armor CLI `age` writes. Files
//! encrypted here decrypt with `age -d` and the reverse. Everything is bounded: messages, not
//! disks, are the payload.
mod bech32;

use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::Aead};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroizing;

const VERSION_LINE: &str = "age-encryption.org/v1";
const X25519_INFO: &[u8] = b"age-encryption.org/v1/X25519";
const HEADER_INFO: &[u8] = b"header";
const PAYLOAD_INFO: &[u8] = b"payload";

/// The file key age v1 wraps for each recipient.
const FILE_KEY_SIZE: usize = 16;
const PAYLOAD_NONCE_SIZE: usize = 16;
const TAG_SIZE: usize = 16;
const CHUNK_SIZE: usize = 64 * 1024;
/// Largest age file this module will parse. Chat messages sit far below it.
pub const MAX_FILE: usize = 1024 * 1024;
/// The header carries one stanza per recipient; anything past this is not a message.
const MAX_STANZAS: usize = 20;
/// A base64 body line inside a header stanza is at most 64 columns, and a stanza body is one
/// wrapped X25519 wrap or less.
const MAX_HEADER: usize = 4096;

const RECIPIENT_HRP: &str = "age";
const SECRET_HRP: &str = "AGE-SECRET-KEY-";
const ARMOR_BEGIN: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
const ARMOR_END: &str = "-----END AGE ENCRYPTED FILE-----";

/// Why an age operation was refused. The text is user presentable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(&'static str);

impl fmt::Display for Error {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		formatter.write_str(self.0)
	}
}

impl std::error::Error for Error {}

/// An X25519 age identity: the private half of an `age1…` recipient.
#[derive(Clone)]
pub struct Identity {
	secret: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for Identity {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		formatter
			.debug_struct("Identity")
			.field("recipient", &self.recipient().encoded())
			.finish()
	}
}

impl Identity {
	/// A fresh random identity.
	pub fn generate() -> Result<Self, Error> {
		let mut secret = [0_u8; 32];
		getrandom::fill(&mut secret).map_err(|_| Error("no system randomness"))?;
		Ok(Self {
			secret: Zeroizing::new(secret),
		})
	}

	/// Builds an identity from its 32 raw secret bytes.
	pub fn from_bytes(bytes: [u8; 32]) -> Self {
		Self {
			secret: Zeroizing::new(bytes),
		}
	}

	/// Reads an `AGE-SECRET-KEY-1…` identity. Surrounding text, such as the comment lines
	/// `age-keygen` writes, is tolerated: the last whitespace-separated token is used.
	pub fn parse(text: &str) -> Result<Self, Error> {
		let token = text
			.split_whitespace()
			.next_back()
			.ok_or(Error("empty age identity"))?;
		let bytes = bech32::decode(token, SECRET_HRP).map_err(Error)?;
		let bytes: [u8; 32] = bytes
			.try_into()
			.map_err(|_| Error("invalid age identity length"))?;
		Ok(Self::from_bytes(bytes))
	}

	/// `AGE-SECRET-KEY-1…` in upper case, as `age-keygen` prints it.
	pub fn encoded(&self) -> String {
		bech32::encode(SECRET_HRP, &*self.secret).to_ascii_uppercase()
	}

	/// The matching `age1…` recipient.
	pub fn recipient(&self) -> Recipient {
		Recipient(x25519_dalek::x25519(
			*self.secret,
			x25519_dalek::X25519_BASEPOINT_BYTES,
		))
	}
}

/// An `age1…` recipient public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient([u8; 32]);

impl Recipient {
	/// Reads an `age1…` recipient, tolerating surrounding text like [`Identity::parse`].
	pub fn parse(text: &str) -> Result<Self, Error> {
		let token = text
			.split_whitespace()
			.next_back()
			.ok_or(Error("empty age recipient"))?;
		let bytes = bech32::decode(token, RECIPIENT_HRP).map_err(Error)?;
		let bytes: [u8; 32] = bytes
			.try_into()
			.map_err(|_| Error("invalid age recipient length"))?;
		// A low-order point can never be a recipient: every stanza to it would be opened by
		// anyone. Refuse it where a key is entered rather than at send time.
		if x25519_dalek::x25519([1; 32], bytes) == [0; 32] {
			return Err(Error("invalid age recipient (low order point)"));
		}
		Ok(Self(bytes))
	}

	/// The `age1…` form, lower case.
	pub fn encoded(&self) -> String {
		bech32::encode(RECIPIENT_HRP, &self.0)
	}
}

/// Encrypts `plaintext` to every recipient and returns the raw age file.
pub fn encrypt(plaintext: &[u8], recipients: &[Recipient]) -> Result<Vec<u8>, Error> {
	if recipients.is_empty() {
		return Err(Error("no recipients"));
	}
	if recipients.len() > MAX_STANZAS {
		return Err(Error("too many recipients"));
	}
	let mut file_key = Zeroizing::new([0_u8; FILE_KEY_SIZE]);
	getrandom::fill(&mut *file_key).map_err(|_| Error("no system randomness"))?;

	let mut header = String::from(VERSION_LINE);
	header.push('\n');
	for recipient in recipients {
		let stanza = wrap_file_key(&file_key, recipient)?;
		header.push_str(&format!("-> X25519 {}\n", stanza.share));
		header.push_str(&stanza.body);
		header.push('\n');
	}
	let mac = header_mac(&file_key, format!("{header}---").as_bytes());
	let header = format!("{header}--- {}\n", b64_encode(&mac, false));
	if header.len() > MAX_HEADER {
		return Err(Error("age header too large"));
	}

	let mut nonce = [0_u8; PAYLOAD_NONCE_SIZE];
	getrandom::fill(&mut nonce).map_err(|_| Error("no system randomness"))?;
	let mut file = header.into_bytes();
	file.extend_from_slice(&nonce);
	file.extend_from_slice(&encrypt_payload(&file_key, &nonce, plaintext));
	Ok(file)
}

/// A header stanza: the ephemeral share and the wrapped file key, both base64 without padding.
struct Stanza {
	share: String,
	body: String,
}

fn wrap_file_key(file_key: &[u8; FILE_KEY_SIZE], recipient: &Recipient) -> Result<Stanza, Error> {
	let mut ephemeral = Zeroizing::new([0_u8; 32]);
	getrandom::fill(&mut *ephemeral).map_err(|_| Error("no system randomness"))?;
	let share = x25519_dalek::x25519(*ephemeral, x25519_dalek::X25519_BASEPOINT_BYTES);
	let shared = x25519_dalek::x25519(*ephemeral, recipient.0);
	if shared == [0; 32] {
		return Err(Error("invalid age recipient (low order point)"));
	}
	let mut salt = [0_u8; 64];
	salt[..32].copy_from_slice(&share);
	salt[32..].copy_from_slice(&recipient.0);
	let wrap_key = derive(&shared, &salt, X25519_INFO)?;
	let cipher = ChaCha20Poly1305::new((&*wrap_key).into());
	let wrapped = cipher
		.encrypt(&[0_u8; 12].into(), file_key.as_slice())
		.map_err(|_| Error("age wrapping failed"))?;
	Ok(Stanza {
		share: b64_encode(&share, false),
		body: b64_encode(&wrapped, false),
	})
}

fn derive(shared: &[u8], salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
	let hkdf = Hkdf::<Sha256>::new(Some(salt), shared);
	let mut key = Zeroizing::new([0_u8; 32]);
	hkdf.expand(info, &mut *key)
		.map_err(|_| Error("age key derivation failed"))?;
	Ok(key)
}

fn header_mac(file_key: &[u8; FILE_KEY_SIZE], header: &[u8]) -> [u8; 32] {
	let key = derive(file_key, &[], HEADER_INFO).expect("32-byte HKDF output");
	let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&*key).expect("any HMAC key length");
	mac.update(header);
	mac.finalize().into_bytes().into()
}

/// The 12-byte chunk nonce: 11 bytes of big-endian counter, then the last-chunk flag.
fn chunk_nonce(counter: u64, last: bool) -> [u8; 12] {
	let mut nonce = [0_u8; 12];
	nonce[3..11].copy_from_slice(&counter.to_be_bytes());
	nonce[11] = u8::from(last);
	nonce
}

fn encrypt_payload(file_key: &[u8; FILE_KEY_SIZE], nonce: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
	let key = derive(file_key, nonce, PAYLOAD_INFO).expect("32-byte HKDF output");
	let cipher = ChaCha20Poly1305::new((&*key).into());
	let mut out =
		Vec::with_capacity(plaintext.len() + TAG_SIZE * (plaintext.len() / CHUNK_SIZE + 2));
	if plaintext.is_empty() {
		out.extend_from_slice(
			&cipher
				.encrypt(&chunk_nonce(0, true).into(), &[][..])
				.expect("encryption of a bounded chunk"),
		);
		return out;
	}
	for (counter, chunk) in plaintext.chunks(CHUNK_SIZE).enumerate() {
		let last = (counter + 1) * CHUNK_SIZE >= plaintext.len();
		let sealed = cipher
			.encrypt(&chunk_nonce(counter as u64, last).into(), chunk)
			.expect("encryption of a bounded chunk");
		out.extend_from_slice(&sealed);
	}
	out
}

/// Decrypts a raw age file with the first identity that matches a stanza.
pub fn decrypt(file: &[u8], identities: &[Identity]) -> Result<Vec<u8>, Error> {
	if file.len() > MAX_FILE {
		return Err(Error("age file too large"));
	}
	let parsed = parse_header(file)?;
	let mut file_key = None;
	'identity: for identity in identities {
		let recipient = identity.recipient();
		for stanza in &parsed.stanzas {
			let Some(share) = stanza.share else {
				continue;
			};
			if stanza.body.len() != FILE_KEY_SIZE + TAG_SIZE {
				continue;
			}
			let shared = x25519_dalek::x25519(*identity.secret, share);
			if shared == [0; 32] {
				continue;
			}
			let mut salt = [0_u8; 64];
			salt[..32].copy_from_slice(&share);
			salt[32..].copy_from_slice(&recipient.0);
			let Ok(key) = derive(&shared, &salt, X25519_INFO) else {
				continue;
			};
			let cipher = ChaCha20Poly1305::new((&*key).into());
			if let Ok(opened) = cipher.decrypt(&[0_u8; 12].into(), stanza.body.as_slice())
				&& opened.len() == FILE_KEY_SIZE
			{
				let mut key = Zeroizing::new([0_u8; FILE_KEY_SIZE]);
				key.copy_from_slice(&opened);
				file_key = Some(key);
				break 'identity;
			}
		}
	}
	let file_key = file_key.ok_or(Error(
		"no stanza matches this age identity (encrypted for someone else)",
	))?;
	let expected = header_mac(&file_key, &parsed.signed);
	if !constant_time_eq(&expected, &parsed.mac) {
		return Err(Error("age header MAC verification failed"));
	}
	let body = &file[parsed.payload_start..];
	if body.len() < PAYLOAD_NONCE_SIZE + TAG_SIZE {
		return Err(Error("age payload too short"));
	}
	let (nonce, body) = body.split_at(PAYLOAD_NONCE_SIZE);
	let nonce: [u8; PAYLOAD_NONCE_SIZE] = nonce.try_into().expect("split at 16");
	decrypt_payload(&file_key, &nonce, body)
}

fn decrypt_payload(
	file_key: &[u8; FILE_KEY_SIZE],
	nonce: &[u8; 16],
	body: &[u8],
) -> Result<Vec<u8>, Error> {
	let key = derive(file_key, nonce, PAYLOAD_INFO)?;
	let cipher = ChaCha20Poly1305::new((&*key).into());
	let mut out = Vec::with_capacity(body.len());
	let mut offset = 0;
	let mut counter = 0_u64;
	while offset < body.len() {
		let remaining = body.len() - offset;
		let size = remaining.min(CHUNK_SIZE + TAG_SIZE);
		let last = size == remaining;
		let chunk = &body[offset..offset + size];
		if !last && size != CHUNK_SIZE + TAG_SIZE {
			return Err(Error("age payload chunk is not full size"));
		}
		let plain = cipher
			.decrypt(&chunk_nonce(counter, last).into(), chunk)
			.map_err(|_| Error("age payload authentication failed (wrong key or damaged data)"))?;
		if last && plain.is_empty() && counter > 0 {
			return Err(Error("age payload has an empty final chunk"));
		}
		out.extend_from_slice(&plain);
		offset += size;
		counter += 1;
	}
	Ok(out)
}

struct ParsedHeader {
	stanzas: Vec<ParsedStanza>,
	/// The header bytes the MAC covers: every line up to and including `---`.
	signed: Vec<u8>,
	mac: [u8; 32],
	payload_start: usize,
}

struct ParsedStanza {
	/// The ephemeral share of an `X25519` stanza; `None` for any other type.
	share: Option<[u8; 32]>,
	body: Vec<u8>,
}

fn parse_header(file: &[u8]) -> Result<ParsedHeader, Error> {
	if file.len() > MAX_HEADER + MAX_FILE {
		return Err(Error("age file too large"));
	}
	let limit = file.len().min(MAX_HEADER);
	let mut lines = file[..limit].split_inclusive(|byte| *byte == b'\n');
	let version = lines.next().ok_or(Error("not an age file"))?;
	if version.strip_suffix(b"\n") != Some(VERSION_LINE.as_bytes()) {
		return Err(Error("not an age file (missing version line)"));
	}
	let mut offset = version.len();
	let mut stanzas = Vec::new();
	loop {
		let line = lines.next().ok_or(Error("age header has no MAC line"))?;
		if let Some(rest) = line.strip_prefix(b"--- ") {
			let text = std::str::from_utf8(rest.strip_suffix(b"\n").unwrap_or(rest))
				.map_err(|_| Error("age header MAC is not text"))?;
			if stanzas.len() > MAX_STANZAS {
				return Err(Error("age header has too many stanzas"));
			}
			let mac = b64_decode(text, false)?;
			let mac: [u8; 32] = mac
				.try_into()
				.map_err(|_| Error("invalid age header MAC length"))?;
			let mut signed = file[..offset].to_vec();
			signed.extend_from_slice(b"---");
			let payload_start = offset + line.len();
			return Ok(ParsedHeader {
				stanzas,
				signed,
				mac,
				payload_start,
			});
		}
		let args = line
			.strip_prefix(b"-> ")
			.ok_or(Error("unexpected line in age header"))?;
		let args = std::str::from_utf8(args.strip_suffix(b"\n").unwrap_or(args))
			.map_err(|_| Error("age stanza is not text"))?;
		let mut parts = args.split(' ').filter(|part| !part.is_empty());
		let kind = parts.next().ok_or(Error("age stanza has no type"))?;
		let share = if kind == "X25519" {
			let share = parts.next().ok_or(Error("age stanza has no key"))?;
			if parts.next().is_some() {
				return Err(Error("age stanza has extra arguments"));
			}
			let share = b64_decode(share, false)?;
			Some(
				<[u8; 32]>::try_from(share.as_slice())
					.map_err(|_| Error("invalid age stanza key length"))?,
			)
		} else {
			None
		};
		offset += line.len();
		// The stanza body is wrapped at 64 columns; the first shorter line ends it.
		let mut body = String::new();
		loop {
			let line = lines.next().ok_or(Error("age header is truncated"))?;
			offset += line.len();
			let text =
				std::str::from_utf8(line).map_err(|_| Error("age stanza body is not text"))?;
			let text = text.strip_suffix('\n').unwrap_or(text);
			if text.len() > 64 {
				return Err(Error("age stanza line is too long"));
			}
			body.push_str(text);
			if text.len() < 64 {
				break;
			}
			if body.len() > 512 {
				return Err(Error("age stanza body is too long"));
			}
		}
		let body = b64_decode(&body, false)?;
		stanzas.push(ParsedStanza { share, body });
	}
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
	a.len() == b.len() && a.iter().zip(b).fold(0_u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64, padded or unpadded. Padding is refused when `pad` is false, as every age
/// header value is unpadded.
fn b64_encode(input: &[u8], pad: bool) -> String {
	let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
	for chunk in input.chunks(3) {
		let word = u32::from_be_bytes([
			0,
			chunk[0],
			*chunk.get(1).unwrap_or(&0),
			*chunk.get(2).unwrap_or(&0),
		]);
		for index in 0..4 {
			if index <= chunk.len() {
				out.push(B64_TABLE[((word >> (18 - 6 * index)) & 63) as usize] as char);
			} else if pad {
				out.push('=');
			}
		}
	}
	out
}

fn b64_decode(text: &str, padded: bool) -> Result<Vec<u8>, Error> {
	if text.len() > MAX_FILE * 4 / 3 + 8 {
		return Err(Error("base64 value too large"));
	}
	let bytes = text.as_bytes();
	if padded && !bytes.len().is_multiple_of(4) {
		return Err(Error("invalid base64 length"));
	}
	let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
	let mut accumulator: u32 = 0;
	let mut bits: u32 = 0;
	for (index, byte) in bytes.iter().enumerate() {
		if *byte == b'=' {
			// Padding is only allowed in the final one or two columns.
			if !padded || index + 2 < bytes.len() || bytes.len() - index > 2 {
				return Err(Error("invalid base64 padding"));
			}
			continue;
		}
		let value = B64_TABLE
			.iter()
			.position(|candidate| candidate == byte)
			.ok_or(Error("invalid base64 character"))? as u32;
		accumulator = (accumulator << 6) | value;
		bits += 6;
		if bits >= 8 {
			bits -= 8;
			out.push(((accumulator >> bits) & 0xff) as u8);
		}
	}
	if bits >= 6 || (bits > 0 && accumulator & ((1 << bits) - 1) != 0) {
		return Err(Error("invalid base64 padding bits"));
	}
	Ok(out)
}

/// Wraps a raw age file in the strict PEM ASCII armor, lines at 64 columns.
pub fn armor(file: &[u8]) -> String {
	let encoded = b64_encode(file, true);
	let mut out = String::with_capacity(encoded.len() + encoded.len() / 64 * 2 + 80);
	out.push_str(ARMOR_BEGIN);
	out.push('\n');
	for line in encoded.as_bytes().chunks(64) {
		out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
		out.push('\n');
	}
	out.push_str(ARMOR_END);
	out
}

/// The first armored age block in `text`, verbatim, if there is one.
pub fn find_armor(text: &str) -> Option<&str> {
	let start = text.find(ARMOR_BEGIN)?;
	let rest = &text[start + ARMOR_BEGIN.len()..];
	let end = rest.find(ARMOR_END)?;
	Some(&text[start..start + ARMOR_BEGIN.len() + end + ARMOR_END.len()])
}

/// Whether `text` carries an armored age block.
pub fn contains_armor(text: &str) -> bool {
	find_armor(text).is_some()
}

/// Decodes the first armored block in `text` back into raw age file bytes.
pub fn dearmor(text: &str) -> Option<Result<Vec<u8>, Error>> {
	let block = find_armor(text)?;
	let inner = block[ARMOR_BEGIN.len()..block.len() - ARMOR_END.len()].trim();
	let lines: Vec<&str> = inner
		.split('\n')
		.map(|line| line.trim_end_matches('\r'))
		.collect();
	// Strict armor: every line but the last is exactly 64 columns.
	if lines.len() > 1 && lines[..lines.len() - 1].iter().any(|line| line.len() != 64) {
		return Some(Err(Error("armored age file has an unexpected line length")));
	}
	if lines.iter().any(|line| line.len() > 64) {
		return Some(Err(Error("armored age file has an unexpected line length")));
	}
	Some(b64_decode(&lines.concat(), true))
}

#[cfg(test)]
mod tests {
	use super::*;

	const RECIPIENT: &str = "age1notakey";
	const SECRET: &str = "AGE-SECRET-KEY-1NOTAKEY";

	#[test]
	fn secret_key_string_has_the_cli_shape() {
		let identity = Identity::generate().unwrap();
		let encoded = identity.encoded();
		assert!(encoded.starts_with("AGE-SECRET-KEY-1"));
		assert!(identity.recipient().encoded().starts_with("age1"));
		let parsed = Identity::parse(&format!("# created: test\n{encoded}\n")).unwrap();
		assert_eq!(parsed.recipient().encoded(), identity.recipient().encoded());
		assert_eq!(
			Recipient::parse(&identity.recipient().encoded())
				.unwrap()
				.encoded(),
			identity.recipient().encoded()
		);
		// Not a well-formed key: the checksum fails.
		assert!(Identity::parse(SECRET).is_err());
		assert!(Recipient::parse(RECIPIENT).is_err());
	}

	#[test]
	fn round_trip_armored_and_tamper_checks() {
		let alice = Identity::generate().unwrap();
		let bob = Identity::generate().unwrap();
		for size in [
			0_usize,
			1,
			63,
			64,
			CHUNK_SIZE - 1,
			CHUNK_SIZE,
			CHUNK_SIZE + 1,
			200_000,
		] {
			let plaintext: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
			let file = encrypt(&plaintext, &[alice.recipient(), bob.recipient()]).unwrap();
			assert!(file.starts_with(b"age-encryption.org/v1\n-> X25519 "));
			// Either recipient opens it.
			assert_eq!(decrypt(&file, &[alice.clone()]).unwrap(), plaintext);
			assert_eq!(decrypt(&file, &[bob.clone()]).unwrap(), plaintext);
			let repaired = &armor(&file);
			let decoded = dearmor(repaired).unwrap().unwrap();
			assert_eq!(decoded, file);
			// A flipped ciphertext byte and a flipped header byte both fail.
			let mut damaged = file.clone();
			*damaged.last_mut().unwrap() ^= 1;
			assert!(decrypt(&damaged, &[bob.clone()]).is_err());
			let mut damaged = file.clone();
			let position = damaged.iter().position(|byte| *byte == b'X').unwrap() + 20;
			damaged[position] ^= 1;
			assert!(decrypt(&damaged, &[bob.clone()]).is_err());
			// A third identity is not a recipient.
			let carol = Identity::generate().unwrap();
			assert!(decrypt(&file, &[carol]).is_err());
		}
	}
}
