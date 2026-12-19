# License: Apache-2.0
cask "clustivo" do
  arch arm: "aarch64-apple-darwin", intel: "x86_64-apple-darwin"

  version "0.1.0"
  sha256 arm:   "0000000000000000000000000000000000000000000000000000000000000000",
         intel: "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/clustivo/clustivo/releases/download/v#{version}/clustivo-v#{version}-#{arch}.dmg",
      verified: "github.com/clustivo/clustivo/"
  name "Clustivo"
  desc "Local-first native GPU Kubernetes Desktop IDE built in Rust and Rune"
  homepage "https://github.com/clustivo/clustivo"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :monterey"

  app "Clustivo.app"
  binary "#{appdir}/Clustivo.app/Contents/MacOS/clustivo"

  zap trash: [
    "~/Library/Application Support/dev.clustivo.app",
    "~/Library/Caches/dev.clustivo.app",
    "~/Library/Preferences/dev.clustivo.app.plist",
    "~/Library/Logs/clustivo",
  ]
end
