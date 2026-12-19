class Kekkai < Formula
  desc "Checks declared AI-agent permissions before generating the environment"
  homepage "https://github.com/sotanengel/kekkai"
  url "https://github.com/sotanengel/kekkai/releases/download/v0.1.0/kekkai-0.1.0-src.tar.gz"
  sha256 "c7d62e74f8192d53558681bb71154327b514171dee055634464ff7d929e6db04"
  license "Apache-2.0"

  depends_on "rust" => :build

  deny_network_access!

  def fetch
    system "cargo", "fetch", *std_cargo_fetch_args
  end

  def install
    system "cargo", "install", *std_cargo_args
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/kekkai --version")

    (testpath/"harness.yaml").write <<~YAML
      apiVersion: harness/v1
      kind: AgentEnvironment
      metadata:
        name: minimal-agent
      model:
        provider: local
        name: llama-3
      runtime:
        backend: docker
        image: ghcr.io/example/agent-runtime:1.4.0
        resources:
          timeout: 30m
      limits:
        cost:
          per_task_usd: 1
        time:
          per_task: 30m
    YAML

    system bin/"kekkai", "plan", "--file", testpath/"harness.yaml"
  end
end
