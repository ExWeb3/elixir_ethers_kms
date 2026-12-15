defmodule EthersKMS.AWS.SignerRoundTripTest do
  # Signs through EthersKMS.FakeKMS, a fake KMS backed by a local key, and checks every
  # signature with ethers' own recovery functions. Tests for signer callbacks and transaction
  # types that the installed ethers does not have are skipped.
  use ExUnit.Case, async: true
  use Mimic

  alias Ethers.Transaction
  alias EthersKMS.AWS.Signer
  alias EthersKMS.EthersCompat
  alias EthersKMS.FakeKMS
  alias EthersKMS.KMSFixtures

  @key_id FakeKMS.key_id()
  @address FakeKMS.address()
  @other_address "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
  @message "Hello from KMS"

  @secp256k1_n FakeKMS.secp256k1_n()
  @half_n div(@secp256k1_n, 2)

  @optional_signer_callbacks [:personal_sign, :sign_typed_data, :sign_authorization]
  @supported_callbacks [
    :sign_transaction
    | Enum.filter(@optional_signer_callbacks, &EthersCompat.optional_callback?/1)
  ]
  @unsupported_callbacks @optional_signer_callbacks -- @supported_callbacks

  # Raw signatures the fake KMS is made to return (see `EthersKMS.FakeKMS.install/1`). The
  # recovery id is the one of the low-s signature, so it ends up in v / y-parity.
  @full_width [r: :full_width, low_s: :full_width]
  @shapes [
    {"low s, recovery id 0", Keyword.merge(@full_width, s: :low, recovery_id: 0)},
    {"low s, recovery id 1", Keyword.merge(@full_width, s: :low, recovery_id: 1)},
    {"high s, recovery id 0", Keyword.merge(@full_width, s: :high, recovery_id: 0)},
    {"high s, recovery id 1", Keyword.merge(@full_width, s: :high, recovery_id: 1)},
    {"r with a leading zero byte", r: :leading_zero, low_s: :full_width},
    {"low s with a leading zero byte", r: :full_width, s: :low, low_s: :leading_zero},
    {"high s whose low-s form has a leading zero byte",
     r: :full_width, s: :high, low_s: :leading_zero}
  ]

  @get_public_key_error {"NotFoundException", "Key '#{@key_id}' does not exist"}
  @sign_error {"KMSInvalidStateException", "#{@key_id} is pending deletion."}

  describe "fake KMS" do
    test "returns a public key in the same DER structure as real KMS" do
      {:ok, %{"PublicKey" => real}} = KMSFixtures.kms_public_key_response()

      assert {:SubjectPublicKeyInfo, algorithm, <<4, _::binary-64>>} =
               :public_key.der_decode(:SubjectPublicKeyInfo, Base.decode64!(real))

      assert {:SubjectPublicKeyInfo, ^algorithm, <<4, _::binary-64>>} =
               :public_key.der_decode(
                 :SubjectPublicKeyInfo,
                 Base.decode64!(FakeKMS.public_key_der_base64())
               )
    end

    test "holds the key of #{@address}" do
      assert Ethers.Utils.public_key_to_address(FakeKMS.public_key()) == @address
    end
  end

  describe "sign_transaction/2" do
    for {name, {:ok, transaction}} <- EthersCompat.transactions(),
        {shape, signature} <- @shapes do
      @tag transaction: transaction, signature: signature
      test "#{name} transaction, KMS returns #{shape}", context do
        FakeKMS.install(signature: context.signature)

        context.transaction
        |> sign_and_recover(:sign_transaction, kms_key_id: @key_id, from: @address)
        |> assert_signed_by_kms()
      end
    end

    for {name, {:unsupported, reason}} <- EthersCompat.transactions() do
      @tag skip: reason
      test "#{name} transaction", do: :ok
    end
  end

  for callback <- @supported_callbacks, callback != :sign_transaction do
    describe "#{callback}/2" do
      for {shape, signature} <- @shapes do
        @tag callback: callback, signature: signature
        test "KMS returns #{shape}", context do
          FakeKMS.install(signature: context.signature)

          context.callback
          |> sample_input()
          |> sign_and_recover(context.callback, kms_key_id: @key_id, from: @address)
          |> assert_signed_by_kms()
        end
      end
    end
  end

  for callback <- @unsupported_callbacks do
    @tag skip: "ethers #{EthersCompat.ethers_version()} has no #{callback}/2 signer callback"
    test "#{callback}/2", do: :ok
  end

  describe "accounts/1" do
    test "returns the checksummed address of the KMS key" do
      FakeKMS.install()

      assert Signer.accounts(kms_key_id: @key_id) == {:ok, [@address]}
      assert [{:get_public_key, %{key_id: @key_id}}] = FakeKMS.requests()
    end

    test "fails without :kms_key_id and makes no KMS request" do
      FakeKMS.install()

      assert Signer.accounts([]) == {:error, :kms_key_not_found}
      assert Signer.accounts(kms_key_id: nil) == {:error, :kms_key_not_found}
      assert FakeKMS.requests() == []
    end

    test "returns the GetPublicKey error" do
      FakeKMS.install(get_public_key: {:error, @get_public_key_error})

      assert Signer.accounts(kms_key_id: @key_id) == {:error, @get_public_key_error}
    end
  end

  describe ":from option" do
    for callback <- @supported_callbacks do
      @tag callback: callback
      test "#{callback}/2 signs without :from", %{callback: callback} do
        FakeKMS.install()

        callback
        |> sample_input()
        |> sign_and_recover(callback, kms_key_id: @key_id)
        |> assert_signed_by_kms()
      end

      @tag callback: callback
      test "#{callback}/2 accepts the key's address in any casing", %{callback: callback} do
        "0x" <> hex = @address

        for from <- [@address, "0x" <> String.downcase(hex), "0x" <> String.upcase(hex)] do
          FakeKMS.install()

          callback
          |> sample_input()
          |> sign_and_recover(callback, kms_key_id: @key_id, from: from)
          |> assert_signed_by_kms()
        end
      end

      @tag callback: callback
      test "#{callback}/2 refuses to sign for another address", %{callback: callback} do
        FakeKMS.install()

        assert sign(callback, kms_key_id: @key_id, from: @other_address) ==
                 {:error, :wrong_public_key}

        assert [{:get_public_key, _}] = FakeKMS.requests()
      end

      @tag callback: callback
      test "#{callback}/2 refuses a :from that is not a 0x hex address", %{callback: callback} do
        "0x" <> hex = @address
        raw_address = Base.decode16!(hex, case: :mixed)

        for from <- [raw_address, hex, "0x1234", "not an address"] do
          FakeKMS.install()

          assert sign(callback, kms_key_id: @key_id, from: from) == {:error, :wrong_public_key},
                 "signed with from: #{inspect(from)}"

          assert_no_sign_request()
        end
      end
    end
  end

  describe "keys that are not secp256k1" do
    for {key_name, key} <- [{"an RSA key", :rsa_2048}, {"a NIST P-256 key", :p256}] do
      @tag key: key
      test "accounts/1 refuses #{key_name}", %{key: key} do
        FakeKMS.install(key: key)

        assert Signer.accounts(kms_key_id: @key_id) == {:error, :unsupported_key_spec}
        assert [{:get_public_key, _}] = FakeKMS.requests()
      end

      for callback <- @supported_callbacks do
        @tag key: key, callback: callback
        test "#{callback}/2 refuses #{key_name}", %{key: key, callback: callback} do
          FakeKMS.install(key: key)

          assert sign(callback, kms_key_id: @key_id) == {:error, :unsupported_key_spec}
          assert [{:get_public_key, _}] = FakeKMS.requests()
        end
      end
    end
  end

  describe "errors" do
    for callback <- @supported_callbacks do
      @tag callback: callback
      test "#{callback}/2 fails without :kms_key_id and makes no KMS request",
           %{callback: callback} do
        FakeKMS.install()

        for opts <- [[], [kms_key_id: nil], [from: @address]] do
          assert sign(callback, opts) == {:error, :kms_key_not_found}
        end

        assert FakeKMS.requests() == []
      end

      @tag callback: callback
      test "#{callback}/2 returns the GetPublicKey error", %{callback: callback} do
        FakeKMS.install(get_public_key: {:error, @get_public_key_error})

        assert sign(callback, kms_key_id: @key_id, from: @address) ==
                 {:error, @get_public_key_error}

        assert [{:get_public_key, _}] = FakeKMS.requests()
      end

      @tag callback: callback
      test "#{callback}/2 returns the Sign error", %{callback: callback} do
        FakeKMS.install(sign: {:error, @sign_error})

        assert sign(callback, kms_key_id: @key_id, from: @address) == {:error, @sign_error}
        assert [{:get_public_key, _}, {:sign, _}] = FakeKMS.requests()
      end
    end
  end

  describe "Ethers API with this signer" do
    if EthersCompat.optional_callback?(:personal_sign) do
      test "Ethers.personal_sign/2" do
        FakeKMS.install()

        assert {:ok, signature} =
                 Ethers.personal_sign(@message,
                   signer: Signer,
                   signer_opts: [kms_key_id: @key_id]
                 )

        assert Ethers.PersonalMessage.recover(@message, signature) == {:ok, @address}
      end
    end

    if EthersCompat.optional_callback?(:sign_typed_data) do
      test "Ethers.sign_typed_data/2" do
        FakeKMS.install()
        typed_data = typed_data()

        assert {:ok, signature} =
                 Ethers.sign_typed_data(typed_data,
                   signer: Signer,
                   signer_opts: [kms_key_id: @key_id]
                 )

        assert typed_data |> Ethers.TypedData.recover_signer(signature) |> unwrap_address() ==
                 @address
      end
    end

    if EthersCompat.optional_callback?(:sign_authorization) do
      test "Ethers.sign_authorization/2 with an authorization" do
        FakeKMS.install()
        authorization = authorization()

        assert {:ok, signed} =
                 Ethers.sign_authorization(authorization,
                   signer: Signer,
                   signer_opts: [kms_key_id: @key_id]
                 )

        assert signed.authorization == authorization
        assert Ethers.Authorization.Signed.recover_authority(signed) == {:ok, @address}
      end

      test "Ethers.sign_authorization/2 fetching the nonce of the KMS address" do
        FakeKMS.install()
        params = authorization() |> Map.from_struct() |> Map.delete(:nonce)

        assert {:ok, signed} =
                 Ethers.sign_authorization(params,
                   signer: Signer,
                   signer_opts: [kms_key_id: @key_id],
                   rpc_client: EthersKMS.FakeRpcClient,
                   rpc_opts: [transaction_count: 42]
                 )

        # Without :from, ethers asks the signer for its account, then the node for its nonce
        assert_received {EthersKMS.FakeRpcClient, :eth_get_transaction_count, @address, "latest"}
        assert signed.authorization == %{authorization() | nonce: 42}
        assert Ethers.Authorization.Signed.recover_authority(signed) == {:ok, @address}

        assert [{:get_public_key, _}, {:get_public_key, _}, {:sign, _}] = FakeKMS.requests()
      end
    end
  end

  # Checks what `sign_and_recover/3` returns: the signature recovers to the KMS key, is low-s,
  # and is the one KMS made (r unchanged, s flipped to n - s if KMS returned a high s).
  defp assert_signed_by_kms(%{address: address, r: r, s: s}) do
    assert address == @address

    s = :binary.decode_unsigned(s)
    assert s <= @half_n, "s is not low: #{s}"

    assert [{:get_public_key, %{key_id: @key_id}}, {:sign, %{r: kms_r, s: kms_s}}] =
             FakeKMS.requests()

    assert :binary.decode_unsigned(r) == kms_r
    assert s in [kms_s, @secp256k1_n - kms_s]
  end

  defp assert_no_sign_request do
    requests = FakeKMS.requests()

    refute Enum.any?(requests, &match?({:sign, _}, &1)),
           "KMS Sign requested: #{inspect(requests)}"
  end

  defp sign(callback, opts), do: sign(sample_input(callback), callback, opts)

  defp sign(input, callback, opts), do: apply(Signer, callback, [input, opts])

  # Signs `input` with `callback`, checks the result's format and recovers the signer with
  # ethers. Returns the recovered address and the signature's r and s.
  defp sign_and_recover(transaction, :sign_transaction, opts) do
    assert {:ok, "0x" <> _ = encoded} = Signer.sign_transaction(transaction, opts)
    assert {:ok, %Transaction.Signed{} = signed} = Transaction.decode(encoded)
    assert signed.payload == transaction

    # r and s are RLP integers, without leading zero bytes
    refute match?(<<0, _::binary>>, signed.signature_r)
    refute match?(<<0, _::binary>>, signed.signature_s)

    %{address: transaction_sender(signed), r: signed.signature_r, s: signed.signature_s}
  end

  if EthersCompat.optional_callback?(:personal_sign) do
    defp sign_and_recover(message, :personal_sign, opts) do
      assert {:ok, signature} = Signer.personal_sign(message, opts)
      {r, s, v} = split_signature(signature)
      assert v in [27, 28]

      assert {:ok, address} = Ethers.PersonalMessage.recover(message, signature)
      %{address: address, r: r, s: s}
    end
  end

  if EthersCompat.optional_callback?(:sign_typed_data) do
    defp sign_and_recover(typed_data, :sign_typed_data, opts) do
      assert {:ok, signature} = Signer.sign_typed_data(typed_data, opts)
      {r, s, v} = split_signature(signature)
      assert v in [27, 28]

      address = typed_data |> Ethers.TypedData.recover_signer(signature) |> unwrap_address()
      %{address: address, r: r, s: s}
    end
  end

  if EthersCompat.optional_callback?(:sign_authorization) do
    defp sign_and_recover(authorization, :sign_authorization, opts) do
      assert {:ok, %Ethers.Authorization.Signed{} = signed} =
               Signer.sign_authorization(authorization, opts)

      assert signed.authorization == authorization
      assert signed.signature_y_parity in [0, 1]
      assert <<_::binary-32>> = signed.signature_r
      assert <<_::binary-32>> = signed.signature_s

      assert {:ok, address} = Ethers.Authorization.Signed.recover_authority(signed)
      %{address: address, r: signed.signature_r, s: signed.signature_s}
    end
  end

  defp sample_input(:sign_transaction) do
    {"EIP-1559", {:ok, transaction}} = List.keyfind(EthersCompat.transactions(), "EIP-1559", 0)
    transaction
  end

  defp sample_input(:personal_sign), do: @message

  if EthersCompat.optional_callback?(:sign_typed_data) do
    defp sample_input(:sign_typed_data), do: typed_data()
  end

  if EthersCompat.optional_callback?(:sign_authorization) do
    defp sample_input(:sign_authorization), do: authorization()
  end

  if EthersCompat.optional_callback?(:sign_typed_data) do
    # The Mail example of EIP-712
    defp typed_data do
      Ethers.TypedData.new!(
        types: %{
          "Person" => [%{name: "name", type: "string"}, %{name: "wallet", type: "address"}],
          "Mail" => [
            %{name: "from", type: "Person"},
            %{name: "to", type: "Person"},
            %{name: "contents", type: "string"}
          ]
        },
        primary_type: "Mail",
        domain: [
          name: "Ether Mail",
          version: "1",
          chain_id: 1,
          verifying_contract: "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
        ],
        message: %{
          "from" => %{"name" => "Cow", "wallet" => "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
          "to" => %{"name" => "Bob", "wallet" => "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
          "contents" => "Hello, Bob!"
        }
      )
    end
  end

  if EthersCompat.optional_callback?(:sign_authorization) do
    defp authorization do
      Ethers.Authorization.new!(
        chain_id: 1337,
        address: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        nonce: 5
      )
    end
  end

  if EthersCompat.optional_callback?(:personal_sign) or
       EthersCompat.optional_callback?(:sign_typed_data) do
    # A 65-byte r ‖ s ‖ v signature as hex
    defp split_signature(signature) do
      assert "0x" <> hex = signature
      assert byte_size(hex) == 130, "not a 65-byte signature: #{inspect(signature)}"
      assert {:ok, <<r::binary-32, s::binary-32, v>>} = Base.decode16(hex, case: :mixed)
      {r, s, v}
    end
  end

  defp transaction_sender(signed) do
    signed
    |> pad_signature_for_old_ethers()
    |> Transaction.Signed.from_address()
    |> unwrap_address()
  end

  if Version.match?(EthersCompat.ethers_version(), "< 1.0.0") do
    # Works around a bug of ethers < 1.0: `Transaction.decode/1` returns r and s without
    # their leading zero bytes (as RLP encodes them) and `from_address/1` does not pad them
    # back to 32 bytes, so it fails with {:error, :invalid_r} or {:error, :invalid_s} on a
    # correct transaction. ethers 1.0 pads them itself.
    defp pad_signature_for_old_ethers(signed) do
      %{signed | signature_r: pad32(signed.signature_r), signature_s: pad32(signed.signature_s)}
    end

    defp pad32(binary), do: <<0::size((32 - byte_size(binary)) * 8), binary::binary>>
  else
    defp pad_signature_for_old_ethers(signed), do: signed
  end

  # Recovery functions of ethers < 1.0 return a bare address
  defp unwrap_address({:ok, "0x" <> _ = address}), do: address
  defp unwrap_address("0x" <> _ = address), do: address
  defp unwrap_address(other), do: flunk("ethers recovered no address: #{inspect(other)}")
end
