# Source of truth for Formula/garm.rb in jindrichskupa/homebrew-tap.
# The `tap` job in .github/workflows/release.yml copies it there on every tag,
# rewriting version and sha256 values from GoReleaser's checksums.txt.
# Edit it here, not in the tap.
class Garm < Formula
  desc "Per-agent cloud credential broker with allowlists, TTLs, JIT approval, and kill-switch"
  homepage "https://github.com/jindrichskupa/garm"
  version "0.0.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/jindrichskupa/garm/releases/download/v#{version}/garm_#{version}_darwin_arm64.tar.gz"
      sha256 "SHA256_DARWIN_ARM64"
    else
      url "https://github.com/jindrichskupa/garm/releases/download/v#{version}/garm_#{version}_darwin_amd64.tar.gz"
      sha256 "SHA256_DARWIN_AMD64"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/jindrichskupa/garm/releases/download/v#{version}/garm_#{version}_linux_arm64.tar.gz"
      sha256 "SHA256_LINUX_ARM64"
    else
      url "https://github.com/jindrichskupa/garm/releases/download/v#{version}/garm_#{version}_linux_amd64.tar.gz"
      sha256 "SHA256_LINUX_AMD64"
    end
  end

  def install
    bin.install "garm"
  end

  service do
    run [opt_bin/"garm", "serve"]
    keep_alive true
    log_path var/"log/garm.log"
    error_log_path var/"log/garm.log"
  end

  def caveats
    <<~EOS
      Initialize a starter config (~/.config/garm/config.yaml):

        garm init                    # for credsd
        garm init --backend aws-cli  # for classic ~/.aws profiles

      Run the broker daemon in the background via Homebrew services:

        brew services start garm

      Then open the live TUI dashboard or wrap your coding agent:

        garm ui
        garm run -- claude
    EOS
  end

  test do
    assert_match "garm version", shell_output("#{bin}/garm --version")
  end
end
