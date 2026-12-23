//! Bech32 (BIP-173) for age keys: the age key format uses it without the
//! 90-character length limit.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS: [u32; 5] = [
	0x3b6a57b2,
	0x2650_8e6d,
	0x1ea1_19fa,
	0x3d42_33dd,
	0x2a14_62b3,
];
/// A key this format can carry is at most a few hundred characters.
const MAX_ENCODED: usize = 512;

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
	let mut chk: u32 = 1;
	for value in values {
		let top = chk >> 25;
		chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(value);
		for (index, generator) in GENERATORS.iter().enumerate() {
			if (top >> index) & 1 == 1 {
				chk ^= generator;
			}
		}
	}
	chk
}

/// The human-readable part, with a zero between its high and low bits.
fn expand(hrp: &str) -> Vec<u8> {
	let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
	out.extend(hrp.bytes().map(|byte| byte >> 5));
	out.push(0);
	out.extend(hrp.bytes().map(|byte| byte & 31));
	out
}

/// Regroups 8-bit bytes into 5-bit values, padding the final group with zeros.
fn to_five(data: &[u8]) -> Vec<u8> {
	let mut out = Vec::with_capacity(data.len().div_ceil(5) * 8);
	let mut accumulator: u32 = 0;
	let mut bits: u32 = 0;
	for byte in data {
		accumulator = (accumulator << 8) | u32::from(*byte);
		bits += 8;
		while bits >= 5 {
			bits -= 5;
			out.push(((accumulator >> bits) & 31) as u8);
		}
	}
	if bits > 0 {
		out.push(((accumulator << (5 - bits)) & 31) as u8);
	}
	out
}

/// Regroups 5-bit values back into bytes, refusing non-zero padding.
fn to_eight(data: &[u8]) -> Result<Vec<u8>, &'static str> {
	let mut out = Vec::with_capacity(data.len() * 5 / 8);
	let mut accumulator: u32 = 0;
	let mut bits: u32 = 0;
	for value in data {
		accumulator = (accumulator << 5) | u32::from(*value);
		bits += 5;
		while bits >= 8 {
			bits -= 8;
			out.push(((accumulator >> bits) & 0xff) as u8);
		}
	}
	if bits >= 5 || accumulator & ((1 << bits) - 1) != 0 {
		return Err("invalid padding in bech32 data");
	}
	Ok(out)
}

/// Encodes `data` with the given human-readable part, in lower case.
pub(crate) fn encode(hrp: &str, data: &[u8]) -> String {
	let hrp = hrp.to_ascii_lowercase();
	let five = to_five(data);
	let mut values = expand(&hrp);
	values.extend_from_slice(&five);
	values.extend_from_slice(&[0; 6]);
	let polymod = polymod(values.into_iter()) ^ 1;
	let mut out = String::with_capacity(hrp.len() + 1 + five.len() + 6);
	out.push_str(&hrp);
	out.push('1');
	for value in five {
		out.push(CHARSET[usize::from(value)] as char);
	}
	for index in 0..6 {
		out.push(CHARSET[((polymod >> (5 * (5 - index))) & 31) as usize] as char);
	}
	out
}

/// Decodes a bech32 string with the exact human-readable part `hrp`.
pub(crate) fn decode(input: &str, hrp: &str) -> Result<Vec<u8>, &'static str> {
	if input.is_empty() || input.len() > MAX_ENCODED {
		return Err("bech32 string length");
	}
	let lower = input.bytes().any(|byte| byte.is_ascii_lowercase());
	let upper = input.bytes().any(|byte| byte.is_ascii_uppercase());
	if lower && upper {
		return Err("mixed case bech32 string");
	}
	if !input.bytes().all(|byte| (33..=126).contains(&byte)) {
		return Err("invalid bech32 character");
	}
	let lowered = input.to_ascii_lowercase();
	let Some(separator) = lowered.rfind('1') else {
		return Err("bech32 separator missing");
	};
	if separator < 1 || separator + 7 > lowered.len() {
		return Err("invalid bech32 separator position");
	}
	if lowered[..separator] != hrp.to_ascii_lowercase() {
		return Err("unexpected bech32 prefix");
	}
	let data: Vec<u8> = lowered[separator + 1..]
		.bytes()
		.map(|byte| {
			CHARSET
				.iter()
				.position(|c| *c == byte)
				.map(|index| index as u8)
		})
		.collect::<Option<Vec<u8>>>()
		.ok_or("invalid bech32 character")?;
	let (payload, checksum) = data.split_at(data.len() - 6);
	let mut values = expand(&lowered[..separator]);
	values.extend_from_slice(payload);
	values.extend_from_slice(&[0; 6]);
	let expected = polymod(values.into_iter()) ^ 1;
	let given = checksum
		.iter()
		.fold(0_u32, |acc, value| (acc << 5) | u32::from(*value));
	if expected != given {
		return Err("invalid bech32 checksum");
	}
	to_eight(payload)
}

#[cfg(test)]
mod tests {
	use super::*;
	#[test]
	fn round_trip_and_rejections() {
		let key = [7_u8; 32];
		let encoded = encode("age", &key);
		assert_eq!(decode(&encoded, "age").unwrap(), key);
		assert_eq!(decode(&encoded.to_uppercase(), "age").unwrap(), key);
		assert!(decode(&encoded, "AGE-SECRET-KEY-").is_err());
		assert!(decode(&encoded[..encoded.len() - 1], "age").is_err());
		let mut mixed = encoded.clone();
		mixed.replace_range(..1, "Q");
		assert!(decode(&mixed, "age").is_err());
	}
}
