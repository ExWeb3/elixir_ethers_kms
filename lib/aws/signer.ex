defmodule EthersKMS.AWS.Signer do
  @moduledoc """
  An `Ethers.Signer` that signs with an AWS KMS key. The private key never leaves KMS.

  ## Signer Options

    - `:kms_key_id` (required): the KMS key ID, key ARN, alias name or alias ARN.
    - `:from` (optional): the address the key is expected to have, in any letter case.
      If it is not the key's address, signing returns `{:error, :wrong_public_key}`.

  ## Callbacks

  | Callback | Needs ethers |
  | --- | --- |
  | `sign_transaction/2` | 0.6.1 or later |
  | `accounts/1` | 0.6.1 or later |
  | `personal_sign/2` | 0.7.0 or later |
  | `sign_typed_data/2` | 0.7.0 or later |
  | `sign_authorization/2` | 0.8.0 or later |

  The optional callbacks are only defined when the installed ethers declares them.

  ## KMS Key

  The key must have key spec `ECC_SECG_P256K1` and key usage `SIGN_VERIFY`, and the caller
  needs the `kms:GetPublicKey` and `kms:Sign` permissions on it. For a key with another key spec,
  every callback returns `{:error, :unsupported_key_spec}` without making the `Sign` request.

  Every signing call makes two KMS requests: `GetPublicKey`, then `Sign`. `accounts/1` only
  makes the `GetPublicKey` request. A failed request is returned as `{:error, reason}`.
  """

  @behaviour Ethers.Signer

  import Ethers, only: [keccak_module: 0, secp256k1_module: 0]

  alias Ethers.Transaction
  alias Ethers.Transaction.Signed
  alias Ethers.Utils, as: EthersUtils

  # Order of the secp256k1 curve. EIP-2 only accepts signatures with s <= n / 2.
  @secp256k1_n 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
  @secp256k1_half_n div(@secp256k1_n, 2)

  # The algorithm of an elliptic curve public key (id-ecPublicKey), and its parameters for the
  # secp256k1 curve.
  @id_ec_public_key {1, 2, 840, 10_045, 2, 1}
  @secp256k1_parameters [
    # OTP 28 and later decode the curve parameters.
    {:namedCurve, {1, 3, 132, 0, 10}},
    # Older OTP versions return them as DER: OBJECT IDENTIFIER 1.3.132.0.10.
    <<6, 5, 43, 129, 4, 0, 10>>
  ]

  @ethers_optional_callbacks Ethers.Signer.behaviour_info(:optional_callbacks)

  @impl true
  def sign_transaction(transaction, opts) do
    digest = transaction |> Transaction.encode() |> keccak_module().hash_256()

    with {:ok, {r, s, recovery_id}} <- sign_digest(digest, opts) do
      signed_transaction = %Signed{
        payload: transaction,
        signature_r: r,
        signature_s: s,
        signature_y_parity_or_v: Signed.calculate_y_parity_or_v(transaction, recovery_id)
      }

      {:ok, signed_transaction |> Transaction.encode() |> EthersUtils.hex_encode()}
    end
  end

  @impl true
  def accounts(opts) do
    with {:ok, key_id} <- kms_key_id(opts),
         {:ok, public_key} <- get_public_key(key_id) do
      {:ok, [EthersUtils.public_key_to_address(public_key)]}
    end
  end

  if {:personal_sign, 2} in @ethers_optional_callbacks do
    @impl true
    def personal_sign(message, opts) do
      digest = Ethers.PersonalMessage.hash(message)

      with {:ok, {r, s, recovery_id}} <- sign_digest(digest, opts) do
        {:ok, EthersUtils.hex_encode(r <> s <> <<recovery_id + 27>>)}
      end
    end
  end

  if {:sign_typed_data, 2} in @ethers_optional_callbacks do
    @impl true
    def sign_typed_data(typed_data, opts) do
      digest = Ethers.TypedData.hash(typed_data)

      with {:ok, {r, s, recovery_id}} <- sign_digest(digest, opts) do
        {:ok, EthersUtils.hex_encode(r <> s <> <<recovery_id + 27>>)}
      end
    end
  end

  if {:sign_authorization, 2} in @ethers_optional_callbacks do
    @impl true
    def sign_authorization(%Ethers.Authorization{} = authorization, opts) do
      digest = Ethers.Authorization.hash(authorization)

      with {:ok, {r, s, recovery_id}} <- sign_digest(digest, opts) do
        {:ok,
         %Ethers.Authorization.Signed{
           authorization: authorization,
           signature_y_parity: recovery_id,
           signature_r: r,
           signature_s: s
         }}
      end
    end
  end

  # Signs a 32-byte digest with the KMS key. Returns r and s as 32-byte binaries (s in its
  # low form) and the recovery id (0 or 1) that recovers the key's public key.
  defp sign_digest(digest, opts) do
    with {:ok, key_id} <- kms_key_id(opts),
         {:ok, public_key} <- get_public_key(key_id),
         :ok <- validate_from(public_key, Keyword.get(opts, :from)),
         {:ok, der_signature} <- kms_sign(digest, key_id),
         {r, s} = decode_der_signature(der_signature),
         {:ok, recovery_id} <- recovery_id(digest, r, s, public_key) do
      {:ok, {r, s, recovery_id}}
    end
  end

  defp kms_key_id(opts) do
    case Keyword.get(opts, :kms_key_id) do
      nil -> {:error, :kms_key_not_found}
      key_id -> {:ok, key_id}
    end
  end

  defp get_public_key(key_id) do
    case key_id |> ExAws.KMS.get_public_key() |> ExAws.request() do
      {:ok, %{"PublicKey" => public_key}} -> secp256k1_public_key(public_key)
      {:error, reason} -> {:error, reason}
    end
  end

  # KMS returns the public key as a base64 DER SubjectPublicKeyInfo. Returns the uncompressed
  # public key, or an error for a key that is not secp256k1.
  defp secp256k1_public_key(public_key_info) do
    case :public_key.der_decode(:SubjectPublicKeyInfo, Base.decode64!(public_key_info)) do
      {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @id_ec_public_key, parameters}, public_key}
      when parameters in @secp256k1_parameters ->
        {:ok, public_key}

      _ ->
        {:error, :unsupported_key_spec}
    end
  end

  defp kms_sign(digest, key_id) do
    request =
      digest
      |> Base.encode64()
      |> ExAws.KMS.sign(key_id, "ECDSA_SHA_256", message_type: "DIGEST")

    case ExAws.request(request) do
      {:ok, %{"Signature" => signature}} -> {:ok, Base.decode64!(signature)}
      {:error, reason} -> {:error, reason}
    end
  end

  defp validate_from(_public_key, nil), do: :ok

  defp validate_from(public_key, from) do
    key_address =
      public_key
      |> EthersUtils.public_key_to_address()
      |> EthersUtils.decode_address!()

    case EthersUtils.decode_address(from) do
      {:ok, ^key_address} -> :ok
      _ -> {:error, :wrong_public_key}
    end
  end

  defp decode_der_signature(der_signature) do
    {:"ECDSA-Sig-Value", r, s} = :public_key.der_decode(:"ECDSA-Sig-Value", der_signature)

    s = if s > @secp256k1_half_n, do: @secp256k1_n - s, else: s

    {<<r::256>>, <<s::256>>}
  end

  defp recovery_id(digest, r, s, public_key) do
    Enum.find_value([0, 1], {:error, :recovery_failed}, fn recovery_id ->
      case secp256k1_module().recover(digest, r, s, recovery_id) do
        {:ok, ^public_key} -> {:ok, recovery_id}
        _ -> nil
      end
    end)
  end
end
