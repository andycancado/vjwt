# vjwt

A simple command-line interface (CLI) tool for encoding and decoding JSON Web Tokens (JWT) written in [V](https://vlang.io/).

## Features

- Encode JWTs with custom payloads and standard claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `jti`).
- Decode JWTs and verify signatures.
- Support for `HS256` algorithm.
- Automatic `iat` (Issued At) claim generation.
- Validation for `exp` (Expiration) and `nbf` (Not Before) claims.

## Installation

To build `vjwt`, you need to have V installed on your system.

```bash
git clone https://github.com/andycancado/vjwt.git
cd vjwt
v . -o vjwt
```

## Usage

### Encoding a JWT

To encode a JWT, use the `encode` command. The secret key is optional if you want to use an empty secret or the `none` algorithm.

```bash
# Basic encoding with a JSON payload (defaults to HS256)
./vjwt encode --secret "my-secret-key" '{"user_id": 123}'

# Encoding without a secret (defaults to HS256 with empty key)
./vjwt encode '{"user_id": 123}'

# Encoding with 'none' algorithm (unsecured JWT)
./vjwt encode --alg none '{"user_id": 123}'
```

#### Encode Options:
- `-S, --secret`: The secret key to sign the JWT with.
- `-A, --alg`: The algorithm to use (Default: `HS256`, supports `none`).
- `-k, --kid`: The Key ID to place in the header.
- `-t, --typ`: The type of token (Default: `JWT`).
- `-i, --iss`: The issuer claim (`iss`).
- `-s, --sub`: The subject claim (`sub`).
- `-a, --aud`: The audience claim (`aud`).
- `-e, --exp`: The expiration time claim (`exp`) in seconds.
- `-n, --nbf`: The not-before time claim (`nbf`) in seconds.
- `--jti`: The JWT ID claim (`jti`).
- `--no-iat`: Prevent automatic `iat` claim addition.
- `--no-typ`: Prevent `typ` from being added to the header.

### Decoding a JWT

To decode a JWT and optionally verify its signature, use the `decode` command.

```bash
# Decode a token without verification
./vjwt decode <token>

# Decode and verify a token with a secret
./vjwt decode <token> --secret "my-secret-key"
# OR
./vjwt decode <token> "my-secret-key"
```

#### Decode Options:
- `-S, --secret`: The secret key to verify the JWT signature.
- `--ignore-exp`: Skip the expiration check.
- `--ignore-nbf`: Skip the not-before check.

## Supported Algorithms

Currently, `vjwt` supports:
- `HS256` (HMAC with SHA-256)
- `none` (Unsecured JWT)

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details (if available) or the `v.mod` file.
