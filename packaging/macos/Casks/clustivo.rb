# License: GPL-3.0-only
cask "clustivo" do
  arch arm: "aarch64-apple-darwin", intel: "x86_64-apple-darwin"

  version "0.3.7"
  sha256 arm:   "0000000000000000000000000000000000000000000000000000000000000000",
         intel: "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/era-oss/clustivo/releases/download/v#{version}/clustivo-gui-v#{version}-#{arch}.dmg",
      verified: "github.com/era-oss/clustivo/"
  name "Clustivo"
  desc "Local-first native GPU Kubernetes Desktop IDE built in Rust and Rune"
  homepage "https://github.com/era-oss/clustivo"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :monterey"

  app "Clustivo.app"
  binary "#{appdir}/Clustivo.app/Contents/MacOS/clustivo"

  zap trash: [
    "~/Library/Application Support/dev.clustivo.clustivo",
    "~/Library/Caches/dev.clustivo.clustivo",
    "~/Library/Application Support/dev.clustivo.app",
    "~/Library/Caches/dev.clustivo.app",
    "~/Library/Preferences/dev.clustivo.app.plist",
    "~/Library/Logs/clustivo",
    "~/.config/clustivo",
  ]
end
