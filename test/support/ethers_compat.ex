defmodule EthersKMS.EthersCompat do
  @moduledoc """
  What the installed ethers release supports, for gating tests at compile time.

  The suite runs against every supported ethers release (see `ETHERS_KMS_ETHERS_VERSION` in
  `mix.exs`), and newer releases add signer callbacks and transaction types.
  """

  @doc "The installed ethers version."
  def ethers_version, do: to_string(Application.spec(:ethers, :vsn))

  @doc "Whether the installed `Ethers.Signer` declares the optional `callback/2`."
  def optional_callback?(callback) do
    {callback, 2} in Ethers.Signer.behaviour_info(:optional_callbacks)
  end

  @doc """
  Unsigned sample transactions of every type, as `{name, {:ok, transaction}}` when the
  installed ethers can build it with the type's `new/1`, or `{name, {:unsupported, reason}}`.
  """
  def transactions do
    [
      {"Legacy with chain id", Ethers.Transaction.Legacy, fn -> legacy_params(1337) end},
      {"Legacy without chain id", Ethers.Transaction.Legacy, fn -> legacy_params(nil) end},
      {"EIP-2930", Ethers.Transaction.Eip2930, &eip2930_params/0},
      {"EIP-1559", Ethers.Transaction.Eip1559, &eip1559_params/0},
      {"EIP-4844", Ethers.Transaction.Eip4844, &eip4844_params/0},
      {"EIP-7702", Ethers.Transaction.Eip7702, &eip7702_params/0}
    ]
    |> Enum.map(fn {name, module, params} -> {name, build(module, params)} end)
  end

  defp build(module, params) do
    if Code.ensure_loaded?(module) do
      case module.new(params.()) do
        {:ok, transaction} ->
          {:ok, transaction}

        {:error, reason} ->
          {:unsupported,
           "#{inspect(module)}.new/1 of ethers #{ethers_version()} rejects it: #{inspect(reason)}"}
      end
    else
      {:unsupported, "ethers #{ethers_version()} has no #{inspect(module)}"}
    end
  end

  @to "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"

  defp legacy_params(chain_id) do
    %{
      chain_id: chain_id,
      nonce: 7,
      gas_price: 20_000_000_000,
      gas: 21_000,
      to: @to,
      value: 1_000_000_000_000_000,
      input: ""
    }
  end

  defp eip2930_params do
    %{
      chain_id: 1337,
      nonce: 7,
      gas_price: 20_000_000_000,
      gas: 30_000,
      to: @to,
      value: 1,
      input: <<0x06, 0xFD, 0xDE, 0x03>>,
      access_list: []
    }
  end

  defp eip1559_params do
    %{
      chain_id: 1337,
      nonce: 2918,
      gas: 23_170,
      to: @to,
      value: 0,
      input: <<0x06, 0xFD, 0xDE, 0x03>>,
      max_fee_per_gas: 87_119_557_365,
      max_priority_fee_per_gas: 1_000_000_000,
      access_list: []
    }
  end

  defp eip4844_params do
    eip1559_params()
    |> Map.put(:max_fee_per_blob_gas, 1_000_000)
    |> Map.put(:blob_versioned_hashes, [<<0x01, 1::248>>, <<0x01, 2::248>>])
  end

  defp eip7702_params do
    authorization =
      struct!(Ethers.Authorization,
        chain_id: 1337,
        address: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        nonce: 3
      )

    signed_authorization =
      struct!(Ethers.Authorization.Signed,
        authorization: authorization,
        signature_y_parity: 1,
        signature_r: :binary.copy(<<0x11>>, 32),
        signature_s: :binary.copy(<<0x22>>, 32)
      )

    Map.put(eip1559_params(), :authorization_list, [signed_authorization])
  end
end
