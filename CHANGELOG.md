# Changelog

## v1.0.0 (Unreleased)

### Breaking changes

- Require Ethers 0.6.1 or later
- Require Elixir 1.18 and Erlang/OTP 27 or later
- Require ex_aws 2.8 and ex_aws_kms 2.7 or later

### Enhancements

- Support Ethers 1.x
- Add `personal_sign/2` (EIP-191)
- Add `sign_typed_data/2` (EIP-712)
- Add `sign_authorization/2` (EIP-7702)
- Return the address of the KMS key from `accounts/1`
- Make the `:from` signer option optional

### Bug fixes

- Fix signing when the KMS signature has a leading zero byte in `r` or `s`
- Return KMS request errors as `{:error, reason}` instead of raising
- Return `{:error, :unsupported_key_spec}` for KMS keys that are not secp256k1
- Fix source links on HexDocs

## v0.1.1 (2026-03-08)

- Loosen dependency versions

## v0.1.0 (2025-01-07)

- Update Ethers to v0.6.1

## v0.0.4 (2024-08-27)

- Update Ethers to v0.5.2

## v0.0.3 (2024-04-02)

### Enhancements

- Update Ethers to v0.4.1

## v0.0.2 (2024-03-05)

### Bug fixes

- Update Ethers to v0.3.1 to fix a bug related to transaction encoding
  https://github.com/ExWeb3/elixir_ethers/pull/92

## v0.0.1 (2024-03-02)

First Release
