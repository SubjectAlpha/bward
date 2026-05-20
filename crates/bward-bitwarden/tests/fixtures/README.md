# Bitwarden Live Fixtures

This directory holds optional `bitwarden.json` for the
`decrypt_real_vault` integration test. The file is gitignored.

## Capture procedure

You need a real Bitwarden account (or self-hosted Vaultwarden) to populate
the fixture. Choose either method:

### Option A: copy a few items from the web vault

1. Log in to https://vault.bitwarden.com (or your self-hosted URL).
2. Open browser devtools → Network tab.
3. Find the request to `/api/sync` and inspect the response. Copy the
   ciphertext (type 2 string starting with `2.`) for a known
   item, and remember what the plaintext should be.
4. From devtools, also capture the response to `/accounts/prelogin` (served by
   the identity host, e.g. `identity.bitwarden.com/accounts/prelogin`) —
   that gives you `kdf` type and `kdfIterations` (and Argon2 params if used).
5. Compose `bitwarden.json` per the schema below.

### Option B: use the official CLI

```bash
bw login me@example.com
bw sync
bw list items > items.json
```
Then extract a few ciphertext + plaintext pairs into `bitwarden.json`.

## Schema

```json
{
  "email": "me@example.com",
  "master_password": "your real master password (sensitive!)",
  "kdf": { "type": "pbkdf2", "iterations": 600000 },
  "items": [
    {
      "ciphertext": "2.abc...|def...|ghi...",
      "expected_plain": "the password you know this encrypts to"
    }
  ]
}
```

For Argon2id accounts:
```json
"kdf": { "type": "argon2id", "iterations": 3, "memory_kib": 65536, "parallelism": 4 }
```

## Running

```bash
cargo test -p bward-bitwarden -- --include-ignored decrypt_real_vault
```

## Safety

`bitwarden.json` contains your real master password and decryptable
ciphertext. It is gitignored. Do not share it. Delete it when you're done.
