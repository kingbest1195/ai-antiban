# Homebrew Cask template for kingbest1195/homebrew-zastava (Casks/zastava.rb)
# Install via: brew install --cask kingbest1195/zastava/zastava
# Note: Official Homebrew/homebrew-cask submission follows Goal #1 notarization
# (Apple Developer ID + xcrun notarytool, required by Homebrew 5.0 policy for new casks).
cask "zastava" do
  version "3.3.0"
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
