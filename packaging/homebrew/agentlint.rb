# Homebrew formula template for agentlint.
#
# After publishing the v0.3.0 GitHub Release, replace each REPLACE_WITH_SHA256_*
# placeholder with the corresponding SHA-256 digest from checksums-sha256.txt:
#   https://github.com/thenayanhazra/agentlint/releases/download/v0.3.0/checksums-sha256.txt
#
# Usage in a Homebrew tap repository (e.g. thenayanhazra/homebrew-tap):
#   cp packaging/homebrew/agentlint.rb Formula/agentlint.rb
#   brew tap thenayanhazra/tap
#   brew install agentlint
class Agentlint < Formula
  desc "Static analyzer for AI agent instruction files and MCP configs"
  homepage "https://github.com/thenayanhazra/agentlint"
  version "0.3.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/thenayanhazra/agentlint/releases/download/v#{version}/agentlint-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_AARCH64_APPLE_DARWIN"
    end

    on_intel do
      url "https://github.com/thenayanhazra/agentlint/releases/download/v#{version}/agentlint-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_X86_64_APPLE_DARWIN"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/thenayanhazra/agentlint/releases/download/v#{version}/agentlint-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_AARCH64_UNKNOWN_LINUX_GNU"
    end

    on_intel do
      url "https://github.com/thenayanhazra/agentlint/releases/download/v#{version}/agentlint-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_X86_64_UNKNOWN_LINUX_GNU"
    end
  end

  def install
    bin.install "agentlint"
  end

  test do
    assert_match "agentlint #{version}", shell_output("#{bin}/agentlint --version")
  end
end
