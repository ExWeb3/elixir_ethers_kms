defmodule EthersKMS.KMSFixtures do
  @moduledoc """
  This module defines fixtures for Signers.
  """

  # Test-only key and signature: the private key is keccak256("ethers_kms test key").
  def kms_public_key_response do
    {:ok,
     %{
       "PublicKey" =>
         "MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEuMB3RyaM5zXkYjNeYSDGNcWCcPinhDKaQIxU9Ke5uucYpDIdRfxR9FRB1L8hBTQ3hi37dOaNyNfN8scenG1Wsg=="
     }}
  end

  def kms_sign_response do
    {:ok,
     %{
       "Signature" =>
         "MEUCIF25apa3oJoqOTUWKl+vrlhTw9PrMWeo4mfKz3Tmt4DBAiEA8bXeULynnjEaPXzbuekSwLFv0A54mtEQoni3YOi4PT8="
     }}
  end
end
