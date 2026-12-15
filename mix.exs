defmodule EthersKMS.MixProject do
  use Mix.Project

  @version "1.0.0"
  @source_url "https://github.com/ExWeb3/elixir_ethers_kms"

  def project do
    [
      app: :ethers_kms,
      version: @version,
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      source_url: @source_url,
      deps: deps(),
      test_coverage: [tool: ExCoveralls],
      description: "A KMS based signer library for Ethers.",
      package: package(),
      docs: docs(),
      dialyzer: dialyzer()
    ]
  end

  defp package do
    [
      licenses: ["Apache-2.0"],
      links: %{"GitHub" => @source_url},
      maintainers: ["Wen Chen"],
      files: ["lib", "mix.exs", "README*", "LICENSE*", "CHANGELOG*"]
    ]
  end

  def cli do
    [
      preferred_envs: [
        coveralls: :test,
        "coveralls.detail": :test,
        "coveralls.post": :test,
        "coveralls.html": :test
      ]
    ]
  end

  defp docs do
    source_ref =
      if String.ends_with?(@version, "-dev") do
        "main"
      else
        @version
      end

    [
      main: "readme",
      extras: [
        "README.md": [title: "Introduction"],
        "CHANGELOG.md": [title: "Changelog"]
      ],
      source_url: @source_url,
      source_ref: source_ref,
      markdown_processor: {ExDoc.Markdown.Earmark, footnotes: true}
    ]
  end

  def dialyzer do
    [flags: [:error_handling, :extra_return, :underspecs, :unknown, :unmatched_returns]]
  end

  # Specifies which paths to compile per environment.
  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  # Run "mix help deps" to learn about dependencies.
  defp deps do
    [
      {:configparser_ex, "~> 5.0"},
      {:ethers, ethers_requirement()},
      {:ex_aws, "~> 2.8"},
      {:ex_aws_kms, "~> 2.7"},
      {:ex_aws_sts, "~> 2.3"},
      {:ex_secp256k1, "~> 0.7"},
      {:sweet_xml, "~> 0.7"},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:excoveralls, "~> 0.18", only: :test},
      {:ex_doc, "~> 0.40", only: :dev, runtime: false},
      {:mimic, "~> 2.5", only: :test}
    ]
  end

  # CI sets ETHERS_KMS_ETHERS_VERSION to test against older ethers releases.
  defp ethers_requirement do
    System.get_env("ETHERS_KMS_ETHERS_VERSION", ">= 0.6.1 and < 2.0.0-0")
  end
end
