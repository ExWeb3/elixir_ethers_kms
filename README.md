# EthersKMS - a KMS Signer for Ethers

EthersKMS is a signer for [Ethers](https://github.com/ExWeb3/elixir_ethers) that signs with a key
held in [AWS KMS](https://aws.amazon.com/kms/), so the private key never leaves KMS.

## Installation

You can install the package by adding `ethers_kms` to the list of
dependencies in your `mix.exs` file:

```elixir
def deps do
  [
    {:ethers_kms, "~> 1.0"}
  ]
end
```

EthersKMS works with Ethers 0.6.1 and later, including 1.x. What it can sign depends on the
installed Ethers:

| Callback | Used for | Ethers |
| --- | --- | --- |
| `sign_transaction/2` | Transactions | 0.6.1 or later |
| `accounts/1` | The address of the key | 0.6.1 or later |
| `personal_sign/2` | [EIP-191](https://eips.ethereum.org/EIPS/eip-191) messages | 0.7 or later |
| `sign_typed_data/2` | [EIP-712](https://eips.ethereum.org/EIPS/eip-712) typed data | 0.7 or later |
| `sign_authorization/2` | [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) authorizations | 0.8 or later |

EthersKMS needs Elixir 1.18 or later and Erlang/OTP 27 or later.

## AWS KMS key

The key must have key spec `ECC_SECG_P256K1` and key usage `SIGN_VERIFY`, for example:

```sh
aws kms create-key --key-spec ECC_SECG_P256K1 --key-usage SIGN_VERIFY
```

Keys with other key specs return `{:error, :unsupported_key_spec}`.

Your application needs the `kms:GetPublicKey` and `kms:Sign` permissions on the key. Each
signature makes two KMS requests: `GetPublicKey`, then `Sign`.

## AWS configuration

EthersKMS calls KMS through [ex_aws](https://github.com/ex-aws/ex_aws):

```elixir
# config/runtime.exs
config :ex_aws,
  http_client: ExAws.Request.Req,
  access_key_id: System.fetch_env!("AWS_ACCESS_KEY_ID"),
  secret_access_key: System.fetch_env!("AWS_SECRET_ACCESS_KEY"),
  security_token: System.get_env("AWS_SESSION_TOKEN"),
  region: System.fetch_env!("AWS_REGION")
```

`ExAws.Request.Req` sends the requests with Req, which Ethers already depends on. Without it,
ex_aws uses its default client, hackney, which you then have to add to your dependencies as
`{:hackney, "~> 4.0"}`.

A [WebIdentityAdapter](https://github.com/ex-aws/ex_aws_sts?tab=readme-ov-file#using-web-identity-tokens-from-env-vars)
can also be used in deployed environments.

## Signer options

- `:kms_key_id` (required): the KMS key ID, key ARN, alias name or alias ARN.
- `:from` (optional): the address of the key. If it does not match the key, signing returns
  `{:error, :wrong_public_key}`.

To get the address of the key:

```elixir
{:ok, [address]} = EthersKMS.AWS.Signer.accounts(kms_key_id: kms_key_id)
```

## Usage

Pass the signer with each call:

```elixir
MyToken.transfer(recipient, 1000)
|> Ethers.send_transaction(
  from: address,
  signer: EthersKMS.AWS.Signer,
  signer_opts: [kms_key_id: kms_key_id]
)
```

Or set it as the default signer:

```elixir
# config/runtime.exs
config :ethers,
  default_signer: EthersKMS.AWS.Signer,
  default_signer_opts: [kms_key_id: System.fetch_env!("KMS_KEY_ID")]
```

The examples below use the default signer.

```elixir
# Transactions
MyToken.transfer(recipient, 1000) |> Ethers.send_transaction(from: address)

# EIP-191 messages
{:ok, signature} = Ethers.personal_sign("Hello world")

# EIP-712 typed data
typed_data =
  Ethers.TypedData.new!(
    primary_type: "Mail",
    types: %{
      "Mail" => [
        %{name: "to", type: "address"},
        %{name: "contents", type: "string"}
      ]
    },
    domain: [name: "Ether Mail", version: "1", chain_id: 1],
    message: %{
      "to" => "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB",
      "contents" => "Hello, Bob!"
    }
  )

{:ok, signature} = Ethers.sign_typed_data(typed_data)

# EIP-7702 authorizations, here sent by the account of the key itself
{:ok, authorization} = Ethers.sign_authorization(%{address: delegate}, executor: :self)

Ethers.send_transaction(%{},
  from: address,
  to: address,
  type: Ethers.Transaction.Eip7702,
  authorization_list: [authorization]
)
```

The [Ethers signing guide](https://ethers.hexdocs.pm/signing.html) covers verifying these
signatures.

The complete documentation is available on [hexdocs](https://ethers-kms.hexdocs.pm/readme.html).
