class Bloodtest < Formula
  desc "Zero-network, read-only-by-default security audit CLI for your local AI dev stack"
  homepage "https://github.com/Vaestro/bloodtest"
  version "0.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Vaestro/bloodtest/releases/download/v0.2.0/bloodtest-v0.2.0-darwin-arm64.tar.gz"
      sha256 "0531ff68c6522a67158e8f502d2a5f4babe86e2ae302f22d1bc9e8a5c6ec3b5f"
    end
  end

  def install
    bin.install "bloodtest"
  end

  test do
    assert_match "bloodtest 0.2.0", shell_output("#{bin}/bloodtest --version")
  end
end
