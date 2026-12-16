defmodule EthersKMS.AWS.SignerTest do
  use ExUnit.Case
  use Mimic

  alias EthersKMS.AWS.Signer
  alias EthersKMS.KMSFixtures

  describe "sign_transaction/2" do
    test "signs the transaction with the correct data" do
      expect(ExAws, :request, fn _ ->
        KMSFixtures.kms_public_key_response()
      end)

      expect(ExAws, :request, fn _ ->
        KMSFixtures.kms_sign_response()
      end)

      transaction = %Ethers.Transaction.Eip1559{
        chain_id: 1337,
        nonce: 2918,
        gas: 23_170,
        to: "0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0",
        value: 0,
        input: Ethers.Utils.hex_decode!("0x06fdde03"),
        max_fee_per_gas: 87_119_557_365,
        max_priority_fee_per_gas: 0
      }

      assert {:ok,
              "0x02f86f820539820b6680851448baf2f5825a8294ffcf8fdee72ac11b5c542428b35eef5769c409f0808406fdde03c080a05db96a96b7a09a2a3935162a5fafae5853c3d3eb3167a8e267cacf74e6b780c1a00e4a21af435861cee5c283244616ed3e093f0cd836adcf2b1d59a72be77e0402"} ==
               Signer.sign_transaction(transaction,
                 kms_key_id: "ddb1aedd-77d1-4b90-a3a8-d77fb82ba533",
                 from: "0x6102E23290882C4B0922Efff3707EC11A4470Bc3"
               )
    end

    test "fails if no kms key id is given" do
      transaction = %Ethers.Transaction.Eip1559{
        chain_id: 1337,
        nonce: 2918,
        gas: 23_170,
        to: "0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0",
        value: 0,
        input: Ethers.Utils.hex_decode!("0x06fdde03"),
        max_fee_per_gas: 87_119_557_365,
        max_priority_fee_per_gas: 0
      }

      assert {:error, :kms_key_not_found} ==
               Signer.sign_transaction(transaction,
                 kms_key_id: nil
               )
    end

    test "signs the transaction when no from address is given" do
      expect(ExAws, :request, fn _ ->
        KMSFixtures.kms_public_key_response()
      end)

      expect(ExAws, :request, fn _ ->
        KMSFixtures.kms_sign_response()
      end)

      transaction = %Ethers.Transaction.Eip1559{
        chain_id: 1337,
        nonce: 2918,
        gas: 23_170,
        to: "0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0",
        value: 0,
        input: Ethers.Utils.hex_decode!("0x06fdde03"),
        max_fee_per_gas: 87_119_557_365,
        max_priority_fee_per_gas: 0
      }

      assert {:ok,
              "0x02f86f820539820b6680851448baf2f5825a8294ffcf8fdee72ac11b5c542428b35eef5769c409f0808406fdde03c080a05db96a96b7a09a2a3935162a5fafae5853c3d3eb3167a8e267cacf74e6b780c1a00e4a21af435861cee5c283244616ed3e093f0cd836adcf2b1d59a72be77e0402"} ==
               Signer.sign_transaction(transaction,
                 kms_key_id: "ddb1aedd-77d1-4b90-a3a8-d77fb82ba533"
               )
    end

    test "fails if from address does not match the public key specified in the signer" do
      expect(ExAws, :request, fn _ ->
        KMSFixtures.kms_public_key_response()
      end)

      transaction = %Ethers.Transaction.Eip1559{
        chain_id: 1337,
        nonce: 2918,
        gas: 23_170,
        to: "0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0",
        value: 0,
        input: Ethers.Utils.hex_decode!("0x06fdde03"),
        max_fee_per_gas: 87_119_557_365,
        max_priority_fee_per_gas: 0
      }

      assert {:error, :wrong_public_key} ==
               Signer.sign_transaction(transaction,
                 kms_key_id: "ddb1aedd-77d1-4b90-a3a8-d77fb82ba533",
                 from: "0x3aad49289Ac2876C9c966FC16b22F6eC5bf081aa"
               )
    end
  end
end
