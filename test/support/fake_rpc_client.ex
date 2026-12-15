defmodule EthersKMS.FakeRpcClient do
  @moduledoc """
  A fake ethers RPC client (`:rpc_client` option) answering only `eth_getTransactionCount`.

  It answers with the `:transaction_count` of its `:rpc_opts` and reports each call to the
  calling process as `{EthersKMS.FakeRpcClient, :eth_get_transaction_count, address, block}`.
  """

  def eth_get_transaction_count(address, block, rpc_opts) do
    send(self(), {__MODULE__, :eth_get_transaction_count, address, block})
    count = Keyword.fetch!(rpc_opts, :transaction_count)
    {:ok, "0x" <> String.downcase(Integer.to_string(count, 16))}
  end
end
