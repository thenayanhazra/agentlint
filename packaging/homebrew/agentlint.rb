# Homebrew formula for agentlint.
#
# Verified SHA-256 digests from v0.3.0 checksums-sha256.txt:
#   https://github.com/thenayanhazra/agentlint/releases/download/v0.3.0/checksums-sha256.txt
#
# Usage:
#   brew tap thenayanhazra/tap
#   brew install agentlint
#   # or in one command:
#   brew install thenayanhazra/tap/agentlint
class Agentlint < Formula
  desc "Static analyzer for AI agent instruction files and MCP configs"
  homepage "https://github.com/thenayanhazra/agentlint"
  version "0.3.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/thenayanhazra/agentlint/releases/download/v#{version}/agentlint-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "75451b1e36995fccd8e665ed5217f7044ec98b5dfaf840a84a03d58ecf217064"
    end

    on_intel do
      url "https://github.com/thenayanhazra/agentlint/releases/download/v#{version}/agentlint-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "508011726420540ee4812ca3f879004902d646c4eb284069422e9c193169df28"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/thenayanhazra/agentlint/releases/download/v#{version}/agentlint-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "9bcffaf63ef964ccfd8f565558eebede237068dd9f60b449313fa8d153f72f4c"
    end

    on_intel do
      url "https://github.com/thenayanhazra/agentlint/releases/download/v#{version}/agentlint-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "b783194e7edbbae06e41ad7c13199d4b05685dfe674508e325e6cc7897d8d6c9"
    end
  end

  def install
    bin.install "agentlint"
  end

  test do
    assert_match "agentlint #{version}", shell_output("#{bin}/agentlint --version")
  end
end
