class Bloodtest < Formula
  desc "Zero-network, zero-subprocess, read-only-by-default security audit CLI for your local AI dev stack"
  homepage "https://github.com/Vaestro/bloodtest"
  version "0.2.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Vaestro/bloodtest/releases/download/v0.2.1/bloodtest-v0.2.1-darwin-arm64.tar.gz"
      sha256 "0a57b88998178729d7426ca2bec015e95eb72ff4e69c7c1dbe0eed6116847bb3"
    end
  end

  def install
    bin.install "bloodtest"
  end

  test do
    assert_match "bloodtest 0.2.1", shell_output("#{bin}/bloodtest --version")
  end
end
