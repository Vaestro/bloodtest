class Bloodtest < Formula
  desc "Zero-network, read-only security audit CLI for your local AI dev stack"
  homepage "https://github.com/Vaestro/bloodtest"
  version "0.1.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Vaestro/bloodtest/releases/download/v0.1.0/bloodtest-v0.1.0-darwin-arm64.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256"
    end
    on_intel do
      url "https://github.com/Vaestro/bloodtest/releases/download/v0.1.0/bloodtest-v0.1.0-darwin-x86_64.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Vaestro/bloodtest/releases/download/v0.1.0/bloodtest-v0.1.0-linux-arm64.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256"
    end
    on_intel do
      url "https://github.com/Vaestro/bloodtest/releases/download/v0.1.0/bloodtest-v0.1.0-linux-x86_64.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256"
    end
  end

  def install
    bin.install "bloodtest"
  end

  test do
    assert_match "bloodtest 0.1.0", shell_output("#{bin}/bloodtest --version")
  end
end
