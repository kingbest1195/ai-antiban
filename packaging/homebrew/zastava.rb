# Homebrew Cask template for kingbest1195/homebrew-zastava (Casks/zastava.rb)
# Install via: brew install --cask kingbest1195/zastava/zastava
# Stage 3 notarized DMG: signed with Apple Developer ID (inside-out, no --deep, preserving
# pinned mihomo SHA-256) + xcrun notarytool + stapled ticket on Zastava_<version>_universal.dmg
# bundling Zastava.app/Contents/Library/SystemExtensions/dev.zastava.app.packet-tunnel.systemextension.
# Official Homebrew/homebrew-cask submission requires this notarized Stage 3 DMG per Homebrew 5.0 policy.
cask "zastava" do
  version "3.3.1"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/kingbest1195/ai-antiban/releases/download/v#{version}/Zastava_#{version}_universal.dmg",
      verified: "github.com/kingbest1195/ai-antiban/"
  name "Zastava"
  desc "AI Network Gateway and Privacy Guardian"
  homepage "https://zastava.site/"

  livecheck do
    url :url
    strategy :github_latest
  end

  auto_updates true
  depends_on macos: ">= :monterey"

  app "Zastava.app"

  zap trash: [
    "~/Library/Application Support/io.zastava.desktop",
    "~/Library/Caches/io.zastava.desktop",
    "~/Library/Logs/io.zastava.desktop",
    "~/Library/Preferences/io.zastava.desktop.plist",
  ]
end
