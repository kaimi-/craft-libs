# craft-sign

`craft-sign` frames Ed25519 detached signatures. It holds no cryptography of its own: Ed25519, SHA-256 and random numbers come from `ring`, base64 from the `base64` crate. It holds no application policy: what a domain means, who is trusted and what to do with a verified key stay in the application. No `unsafe`, no panics; every input is treated as hostile and every read is bounded.

## The signed message

`Message` is one buffer: a domain, a zero byte, then the payload. A domain is 1 to 128 bytes of printable ASCII (0x20 to 0x7E), with no space first, last or doubled. A signature made for one domain does not verify for another. The payload is read into the buffer (`push_payload`, `read_payload`, `read_file`), so a large file is signed or verified without a second copy. `read_file` reserves the capacity once from the file's length.

## The record

A detached text record, at most 512 bytes, exactly five lines, each ending in LF:

```text
craft-signature v1
algorithm ed25519
domain <the domain>
key <standard base64 of the 32-byte public key, padded>
signature <standard base64 of the 64-byte signature, padded>
```

Reading is strict: one space between name and value, no carriage return, no other line, canonical base64 (padding required, no stray bits) and exact lengths. The first line is checked before the size, so `craft-signature v2` of any length is an unknown version, not "too long". `verify(record, &message)` parses, checks that the record's domain is the message's, verifies, and returns the key that signed. Keys of small order are not refused; `ring` accepts any 32 bytes that decode to a point.

## Keys and fingerprints

`PublicKey::to_text` is `ed25519:` and the key's padded base64. `PublicKey::fingerprint` is SHA-256 of `ed25519`, a zero byte and the key; its `Display` is the first 16 bytes as eight groups of four lower-case hex digits. A fingerprint is for people to compare; programs compare whole keys.

## Files

`read_detached(path)` returns the record's bytes (at most 513, so a caller sees "too long" from `Record::parse`) or `None` when `symlink_metadata` says the path is not found; a link that leads nowhere is a refusal. `Message::read_file` and `read_detached` check the metadata for a regular file before the open, check the handle again after it, and on Unix open with `O_NONBLOCK`, so a FIFO or a device, even one swapped in between, cannot hang the read.

## Feature `sign`

Off by default; it adds no dependency. `SigningKey::generate` returns a key and its `KeyFile` (`craft-signing-key v1`, `algorithm ed25519`, `pkcs8 <base64>`, at most 1 KiB). `KeyFile::write_new` creates a new file, never over an existing one, with mode 0600 on Unix. `SigningKey::from_key_file` reads one, `read_key_file` reads it from a path under the same bounds, and `SigningKey::sign` signs a `Message`. `Debug` and `Display` of the key types never show the private key.

## Tests

`tests/it/` is the one integration binary. Keys are made at run time; no private key or signature is stored. The fingerprint's known answer is for a public constant key, computed with `sha256sum`. Tests that need signing run with `--all-features`.
