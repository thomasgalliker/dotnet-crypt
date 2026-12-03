# dotnet-crypt

[![Version](https://img.shields.io/nuget/v/dotnet-crypt.svg)](https://www.nuget.org/packages/dotnet-crypt)  [![Downloads](https://img.shields.io/nuget/dt/dotnet-crypt.svg)](https://www.nuget.org/packages/dotnet-crypt) [![Buy Me a Coffee](https://img.shields.io/badge/support-buy%20me%20a%20coffee-FFDD00)](https://buymeacoffee.com/thomasgalliker)

`dotnet-crypt` is a .NET tool that encrypts and decrypts files and folders with a password.
It needs no key server or account and uses only the cryptography built into .NET.

## Download and Install dotnet-crypt

This tool is available on nuget.org. It runs on .NET 10 and .NET 11.

```bash
dotnet tool install --global dotnet-crypt
```

## Getting Started

### Encrypt

```bash
dotnet-crypt encrypt -i appsettings.json
```

This writes `appsettings.json.encrypted`. Folders work the same way: the whole folder is packed into a single
encrypted file, so file names and the folder layout are hidden as well.

```bash
dotnet-crypt encrypt -i ./secrets -o secrets.backup --cipher chacha20-poly1305
```

### Decrypt

```bash
dotnet-crypt decrypt -i appsettings.json.encrypted
```

The `.encrypted` extension is removed again. If the input does not end with `.encrypted`, pass the output path with `-o`.
Whether a file or a folder is restored is stored in the encrypted file.

Because the tool is called `dotnet-crypt`, it can also be invoked as `dotnet crypt encrypt ...`.

### Options

| Option | Description |
|---|---|
| `-i`, `--in` | The input file or folder (required). It can also be passed as first argument without `-i`. |
| `-o`, `--out` | The output path. If omitted, `.encrypted` is added to or removed from the input path. |
| `-p`, `--password` | The password. |
| `--cipher` | Encrypt only: `aes256-gcm` (default), `aes192-gcm`, `aes128-gcm` or `chacha20-poly1305`. Decryption reads the cipher from the file. |
| `-f`, `--overwrite` | Replaces the output file or folder if it already exists. |

### Password

The password is taken from the first of these sources that is available:

1. `-p` / `--password` (prints a warning: command line arguments end up in the shell history),
2. the environment variable `DOTNET_CRYPT_PASSWORD`,
3. an interactive prompt (asked twice when encrypting).

If none is available (e.g. in a CI pipeline without the environment variable), the tool fails.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Error (invalid arguments, file not found, output exists, damaged input, ...) |
| `2` | Wrong password |

## How it works

- The password is stretched with **PBKDF2-HMAC-SHA256** (600,000 iterations, 16-byte random salt).
- Data is encrypted with **AES-GCM** (128, 192 or 256-bit key; default 256) or **ChaCha20-Poly1305** in 64 KiB chunks,
  so files of any size are streamed and never held in memory. All ciphers are authenticated and built into .NET.
  Every chunk is authenticated; reordered, removed, truncated or modified data is detected.
- A password check value in the header tells a wrong password apart from damaged data.
- Output is first written to a temporary file or folder and moved into place only after everything was verified.
  A wrong password or a damaged file never leaves partially decrypted data behind.

### File format (version 1)

| Bytes | Content |
|---|---|
| 4 | Magic `DCRY` |
| 1 | Format version (`1`) |
| 1 | Content kind (`1` = file, `2` = folder as tar archive) |
| 1 | Key derivation (`1` = PBKDF2-HMAC-SHA256) |
| 1 | Cipher (`1` = AES-128-GCM, `2` = AES-192-GCM, `3` = AES-256-GCM, `4` = ChaCha20-Poly1305) |
| 4 | PBKDF2 iterations (little-endian) |
| 16 | Salt |
| 4 | Chunk size (little-endian) |
| 7 | Nonce prefix |
| 16 | Password check |
| ... | Chunks: ciphertext + 16-byte tag |

Each chunk's nonce is the nonce prefix, a 4-byte big-endian chunk counter and a last-chunk flag byte.
The complete header is the associated data of every chunk.

## Contribution

If you find a bug or want to propose a new feature, feel free to create a new
issue [here](https://github.com/thomasgalliker/dotnet-crypt/issues/new/choose).
Please use the predefined issue templates when submitting a new issue.

## License

dotnet-crypt is licensed under the [MIT License](LICENSE).
