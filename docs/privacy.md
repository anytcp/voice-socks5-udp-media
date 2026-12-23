# Message encryption and per-account device identity

## age-encrypted messages (December 23, 2026)

Serein can encrypt a chat message in the [age](https://age-encryption.org/v1) file format and
decrypt such blocks while they are shown. Interoperability is with the plain `age` CLI
(`age -r` / `age -d`) and with Privicord's pure-Kotlin implementation: X25519 recipients,
HKDF-SHA-256, ChaCha20-Poly1305, 64 KiB STREAM chunks and the strict PEM armour
(`-----BEGIN AGE ENCRYPTED FILE-----`).

- `crates/age` holds the format: `Identity` (`AGE-SECRET-KEY-1…`), `Recipient` (`age1…`),
  `encrypt`, `decrypt`, `armor`, `dearmor`, plus bech32. It is bounded: one MiB per file, 20
  recipients, 64-column stanza bodies. It is the only place that does cryptography.
- The lock in the composer is a per-chat switch. Off, Enter sends plain text. On, the chat is in
  automatic mode: `submit_composer` seals the draft before sending it, so nothing leaves as
  plaintext, and a failure stops the send instead of falling back. Turning it on needs a contact
  bound to the chat; without one the picker opens first, and a right click always opens it.
- The picker dialog binds contacts to the open chat and encrypts the current draft once
  ("Encrypt and send"). The account's own recipient is added to the recipients, so the sender can
  read back what they sent; Chat only ever carries ciphertext.
- Incoming blocks are decrypted as they are displayed (message body, reply preview and thread
  preview) when the account's identity opens them, and left as they arrived otherwise. The
  plaintext cache is bounded to 512 entries and dropped when the identity changes.
- Settings > Private Messaging holds the account's identity (generate, reveal, copy), its
  contacts, the "decrypt while reading" switch and the account's reported device profile.

### What is stored

Account-scoped, in the local SQLite store (schema 30):

| Table | Row | Bound |
|---|---|---|
| `age_states` | the account's `AGE-SECRET-KEY-1…`, named contacts (`age1…`), chat → contact bindings and the chats whose messages are always encrypted | 16 KiB, 64 contacts, 512 chats, 16 contacts per chat |
| `device_profiles` | platform preset, reported locale and timezone | 2 KiB |

`forget_account` removes both. The private key never leaves the local store and the process; it
is not sent to Discord and not synced. Other clients cannot decrypt what they were not
addressed in: the recipient list of a message is only discoverable by trying keys.

### Limits

- Only the X25519 recipient type is implemented; scrypt/passphrase, plugin and ssh recipients
  are refused rather than guessed.
- A chat message must carry the whole armoured block, so the plaintext is limited to roughly
  what fits under the account's message limit (about 1.4 KiB of text per message at 2000
  characters).
- Nothing here authenticates the peer beyond the key the owner typed into the contact list.
- Automatic mode covers text. Attachments and stickers are sent as they are; an attachment-only
  message carries no text to encrypt.

## Per-account reported device identity (December 23, 2026)

Discord receives a device identity on every connection: `X-Super-Properties`, the Gateway
identify, `X-Discord-Locale`/`X-Discord-Timezone`, `Accept-Language`, `X-Installation-ID`,
the User-Agent and client hints, and the device cookies it sets (`__dcfduid`, `__sdcfduid`).
Two accounts signed in on one machine otherwise report one device.

- `model::privacy::DeviceProfile` is stored per account (`device_profiles`). The platform
  preset replaces the reported OS version, architecture, Linux desktop fields, User-Agent
  platform token, client hints and the TLS/HTTP2 handshake platform, so a payload never mixes
  two platforms. The reported locale and timezone replace `system_locale`,
  `Accept-Language`, `X-Discord-Locale` and `X-Discord-Timezone`; empty means "follow the
  system".
- The cookies and installation ID are kept per account in `discord-device-<id>.json` beside
  `discord-device.json`; switching accounts swaps the whole device, signing out returns to the
  shared one. The file shape and bounds are the ones described in
  [authentication.md](authentication.md).
- `Native` (the default) reports this machine as it is. Presets are the recorded desktop
  metadata of Windows 11, Windows 10 and macOS 15; they are not a claim about the host.

### Limits

- The embedded verification webview keeps its real engine User-Agent: it runs locally, and
  changing it would change what the challenge page sees of its own renderer.
- The TLS handshake varies only by platform preset; the Chromium profile version is the same
  for every account.
- Voice and media connections use the same per-account device as REST and the Gateway.

## Testing

`crates/age` unit tests cover round trips from empty to 200 KiB, multiple recipients, tamper
detection and key parsing; interoperability with `age` v1.2.1 was checked both ways
(armour, 200 KiB, `age-keygen` keys). `crates/client-core` tests the profile's effect on the
super-properties payload and its return to the host identity. `crates/ui` tests the display
hook with a block for this identity, a block for someone else and decryption off.
