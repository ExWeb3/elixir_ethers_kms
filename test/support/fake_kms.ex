defmodule EthersKMS.FakeKMS do
  @moduledoc """
  A fake AWS KMS for tests, backed by a fixed local secp256k1 key.

  The key is Anvil's first dev account, so results are easy to cross-check:

  - private key `0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80`
  - address `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`

  `install/1` stubs `ExAws.request/1` (with Mimic) for the calling test process. The fake
  answers the two operations the signer uses, in the format real KMS uses:

  - `GetPublicKey` returns the key as a base64 DER `SubjectPublicKeyInfo`.
  - `Sign` returns a base64 DER `ECDSA-Sig-Value` made by OpenSSL, which (like KMS) does not
    normalize `s`, so a high `s` comes back about half of the time.

  It checks every request against the operation `ExAws.KMS` builds for the expected key id
  (and, for `Sign`, `ECDSA_SHA_256` over a 32-byte `DIGEST`) and raises on anything else.

  It can also pretend to hold a key the signer must refuse (see the `:key` option).

  Each request is reported to the test process; read them with `requests/0`.
  """

  import Bitwise

  @key_id "arn:aws:kms:us-east-1:111122223333:key/fake-0000-4000-8000-000000000000"
  @private_key Base.decode16!("AC0974BEC39A17E36BA4A6B4D238FF944BACB478CBED5EFCAE784D7BF4F2FF80")
  @address "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"

  # Named curves of KMS keys of spec ECC_SECG_P256K1 and ECC_NIST_P256
  @secp256k1_oid {1, 3, 132, 0, 10}
  @secp256r1_oid {1, 2, 840, 10_045, 3, 1, 7}

  @secp256k1_n 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
  @half_n div(@secp256k1_n, 2)
  # A 32-byte big-endian number below this has a leading zero byte
  @leading_zero_limit 1 <<< 248

  @max_attempts 20_000

  @doc "The KMS key id the fake answers for."
  def key_id, do: @key_id

  @doc "The checksummed address of the fake KMS key."
  def address, do: @address

  @doc "The secp256k1 curve order."
  def secp256k1_n, do: @secp256k1_n

  @doc "The uncompressed (65 byte) public key of the fake KMS key."
  def public_key do
    {public_key, _private_key} = :crypto.generate_key(:ecdh, :secp256k1, @private_key)
    public_key
  end

  @doc """
  The base64 DER `SubjectPublicKeyInfo` that GetPublicKey returns for a key of type `key` (see
  the `:key` option of `install/1`).
  """
  def public_key_der_base64(key \\ :secp256k1)

  def public_key_der_base64(:secp256k1),
    do: subject_public_key_info({{:ECPoint, public_key()}, {:namedCurve, @secp256k1_oid}})

  def public_key_der_base64(:p256) do
    {public_key, _private_key} = :crypto.generate_key(:ecdh, :secp256r1)
    subject_public_key_info({{:ECPoint, public_key}, {:namedCurve, @secp256r1_oid}})
  end

  def public_key_der_base64(:rsa_2048), do: subject_public_key_info(rsa_public_key())

  # pem_entry_encode/2 gives the same DER on every OTP release. der_encode/2 does not: before
  # OTP 28 it wants the AlgorithmIdentifier parameters already DER encoded.
  defp subject_public_key_info(public_key) do
    {:SubjectPublicKeyInfo, der, :not_encrypted} =
      :public_key.pem_entry_encode(:SubjectPublicKeyInfo, public_key)

    Base.encode64(der)
  end

  # Generating an RSA key is slow, so the tests share one
  defp rsa_public_key do
    case :persistent_term.get({__MODULE__, :rsa_public_key}, nil) do
      nil ->
        rsa_private_key = :public_key.generate_key({:rsa, 2048, 65_537})
        public_key = {:RSAPublicKey, elem(rsa_private_key, 2), elem(rsa_private_key, 3)}
        :persistent_term.put({__MODULE__, :rsa_public_key}, public_key)
        public_key

      public_key ->
        public_key
    end
  end

  @doc """
  Stubs `ExAws.request/1` with the fake for the calling process.

  ## Options

  - `:signature` - constraints the raw signature returned by Sign must satisfy. The fake signs
    again (up to #{@max_attempts} times) until they all hold. Keys:
    - `r: :leading_zero | :full_width` - `r` is below `2^248`, so as 32 bytes it has a
      leading zero byte, or it is not.
    - `s: :high | :low` - the raw `s` is above `n/2` or not.
    - `low_s: :leading_zero | :full_width` - the same for the low-s form of `s`,
      `min(s, n - s)`.
    - `recovery_id: 0 | 1` - the recovery id of the low-s signature.
  - `:get_public_key` - a value to return from GetPublicKey instead of the key, such as an
    `{:error, reason}` tuple. The request is still checked and reported.
  - `:sign` - a value to return from Sign instead of a signature. The request is still checked
    and reported.
  - `:key_id` - the key id requests must use. Defaults to `key_id/0`.
  - `:key` - the type of key the fake holds: `:secp256k1` (the default), or `:rsa_2048` or
    `:p256` (NIST P-256), which the signer must refuse. With those GetPublicKey returns a
    fresh key of that type and Sign raises.
  """
  def install(opts \\ []) do
    opts = Keyword.put(opts, :test_pid, self())
    Mimic.stub(ExAws, :request, &request(&1, opts))
  end

  @doc """
  Returns the requests the fake has received since the last call, in order, and forgets them.

  Each one is `{:get_public_key, %{key_id: key_id}}` or
  `{:sign, %{key_id: key_id, digest: digest, r: r, s: s}}` where `r` and `s` are the raw
  integers of the signature returned (`nil` when `:sign` scripted the answer).
  """
  def requests do
    receive do
      {__MODULE__, request} -> [request | requests()]
    after
      0 -> []
    end
  end

  @doc false
  def request(%ExAws.Operation.JSON{data: %{"Action" => "GetPublicKey"}} = operation, opts) do
    key_id = Keyword.get(opts, :key_id, @key_id)
    check_key_id!(operation, key_id)
    check_operation!(operation, ExAws.KMS.get_public_key(key_id))

    report(opts, {:get_public_key, %{key_id: key_id}})

    Keyword.get_lazy(opts, :get_public_key, fn ->
      key = Keyword.get(opts, :key, :secp256k1)
      {key_spec, signing_algorithms} = key_spec(key)

      {:ok,
       %{
         "CustomerMasterKeySpec" => key_spec,
         "KeyId" => key_id,
         "KeySpec" => key_spec,
         "KeyUsage" => "SIGN_VERIFY",
         "PublicKey" => public_key_der_base64(key),
         "SigningAlgorithms" => signing_algorithms
       }}
    end)
  end

  def request(%ExAws.Operation.JSON{data: %{"Action" => "Sign"} = data} = operation, opts) do
    key_id = Keyword.get(opts, :key_id, @key_id)
    check_key_id!(operation, key_id)
    check_field!(data, "SigningAlgorithm", "ECDSA_SHA_256")
    check_field!(data, "MessageType", "DIGEST")
    digest = decode_digest!(data["Message"])

    check_operation!(
      operation,
      ExAws.KMS.sign(data["Message"], key_id, "ECDSA_SHA_256", message_type: "DIGEST")
    )

    case Keyword.get(opts, :key, :secp256k1) do
      :secp256k1 ->
        :ok

      key ->
        report(opts, {:sign, %{key_id: key_id, digest: digest, r: nil, s: nil}})
        raise ArgumentError, "FakeKMS: Sign request for a #{key} key, which is not secp256k1"
    end

    case Keyword.fetch(opts, :sign) do
      {:ok, response} ->
        report(opts, {:sign, %{key_id: key_id, digest: digest, r: nil, s: nil}})
        response

      :error ->
        constraints = Keyword.get(opts, :signature, [])
        {der, r, s} = sign_until(digest, constraints, @max_attempts)
        report(opts, {:sign, %{key_id: key_id, digest: digest, r: r, s: s}})

        {:ok,
         %{
           "KeyId" => key_id,
           "Signature" => Base.encode64(der),
           "SigningAlgorithm" => "ECDSA_SHA_256"
         }}
    end
  end

  def request(operation, _opts) do
    raise ArgumentError, "FakeKMS: unexpected request #{inspect(operation)}"
  end

  defp key_spec(:secp256k1), do: {"ECC_SECG_P256K1", ["ECDSA_SHA_256"]}
  defp key_spec(:p256), do: {"ECC_NIST_P256", ["ECDSA_SHA_256"]}

  defp key_spec(:rsa_2048) do
    {"RSA_2048",
     [
       "RSASSA_PKCS1_V1_5_SHA_256",
       "RSASSA_PKCS1_V1_5_SHA_384",
       "RSASSA_PKCS1_V1_5_SHA_512",
       "RSASSA_PSS_SHA_256",
       "RSASSA_PSS_SHA_384",
       "RSASSA_PSS_SHA_512"
     ]}
  end

  defp report(opts, request), do: send(Keyword.fetch!(opts, :test_pid), {__MODULE__, request})

  defp check_key_id!(%{data: data}, key_id), do: check_field!(data, "KeyId", key_id)

  defp check_field!(data, field, expected) do
    case Map.fetch(data, field) do
      {:ok, ^expected} ->
        :ok

      {:ok, other} ->
        raise ArgumentError,
              "FakeKMS: expected #{field} #{inspect(expected)}, got #{inspect(other)}"

      :error ->
        raise ArgumentError, "FakeKMS: request has no #{field}: #{inspect(data)}"
    end
  end

  # The whole operation must be the one `ExAws.KMS` builds for these arguments: no other
  # fields, the right service, headers and target.
  defp check_operation!(operation, expected) do
    if operation != expected do
      raise ArgumentError,
            "FakeKMS: unexpected request\n#{inspect(operation)}\nexpected\n#{inspect(expected)}"
    end
  end

  defp decode_digest!(message) when is_binary(message) do
    case Base.decode64(message) do
      {:ok, <<_::binary-32>> = digest} ->
        digest

      {:ok, other} ->
        raise ArgumentError,
              "FakeKMS: Sign message must be a 32-byte digest, got #{byte_size(other)} bytes"

      :error ->
        raise ArgumentError, "FakeKMS: Sign message is not base64: #{inspect(message)}"
    end
  end

  defp decode_digest!(message) do
    raise ArgumentError, "FakeKMS: Sign message must be a base64 string: #{inspect(message)}"
  end

  defp sign_until(_digest, constraints, 0) do
    raise "FakeKMS: no signature satisfying #{inspect(constraints)} in #{@max_attempts} attempts"
  end

  defp sign_until(digest, constraints, attempts_left) do
    der = :crypto.sign(:ecdsa, :sha256, {:digest, digest}, [@private_key, :secp256k1])
    {:"ECDSA-Sig-Value", r, s} = :public_key.der_decode(:"ECDSA-Sig-Value", der)

    if Enum.all?(constraints, &satisfies?(&1, digest, r, s)) do
      {der, r, s}
    else
      sign_until(digest, constraints, attempts_left - 1)
    end
  end

  defp satisfies?({:r, width}, _digest, r, _s), do: width?(r, width)
  defp satisfies?({:s, :high}, _digest, _r, s), do: s > @half_n
  defp satisfies?({:s, :low}, _digest, _r, s), do: s <= @half_n
  defp satisfies?({:low_s, width}, _digest, _r, s), do: width?(low_s(s), width)

  defp satisfies?({:recovery_id, recovery_id}, digest, r, s) when recovery_id in [0, 1] do
    recovery_id(digest, r, low_s(s)) == recovery_id
  end

  defp satisfies?(constraint, _digest, _r, _s) do
    raise ArgumentError, "FakeKMS: unknown signature constraint #{inspect(constraint)}"
  end

  defp width?(value, :leading_zero), do: value < @leading_zero_limit
  defp width?(value, :full_width), do: value >= @leading_zero_limit

  defp low_s(s), do: min(s, @secp256k1_n - s)

  # Only used to pick which signature to return, never to check the signer's output
  defp recovery_id(digest, r, s) do
    public_key = public_key()

    Enum.find(0..1, fn recovery_id ->
      ExSecp256k1.recover(digest, <<r::256>>, <<s::256>>, recovery_id) == {:ok, public_key}
    end)
  end
end
