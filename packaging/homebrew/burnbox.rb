class Burnbox < Formula
  desc "Zero-trust ephemeral sandboxes for untrusted repos and AI agents"
  homepage "https://github.com/rijan-poudel/Burnbox"
  version "0.2.2"
  license "MIT"

  # The url/sha256 sit at the top level (not inside on_macos) so that
  # `brew readall --os=all --arch=all` can load the formula on every platform;
  # the depends_on lines below are what make macOS + Apple Silicon the only
  # supported platform. Intel Macs and Linux use the release archives or
  # install.sh (see the homepage).
  url "https://github.com/rijan-poudel/Burnbox/releases/download/v#{version}/burnbox-darwin-arm64.tar.gz"
  sha256 "8d91823ac24d9f92bbe9ddae720cec2f31775bc926774325cb8d33e39dd5d5e2"

  depends_on :macos
  depends_on arch: :arm64

  def install
    # The tarball has a single top-level directory burnbox-darwin-arm64/.
    bin.install "burnbox"
    doc.install "LICENSE", "README.md"
  end

  def caveats
    <<~EOS
      burnbox is installed. Tier 1 (audit, --dry-run, portable sandbox) works
      immediately.

      For Tier 2/3 — a real Linux microVM with its own kernel — the host still
      needs Tart, Softnet with its SUID bit, and a ~3 GB base image. Burnbox
      installs all of that for you in one explicit command (it is the only
      command that may run brew, sudo and tart clone):

        burnbox setup --yes

      Preview the plan first with `burnbox setup` (no --yes = no changes), and
      check the result with `burnbox doctor`.
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/burnbox --version")
    assert_match "USAGE", shell_output("#{bin}/burnbox --help")
  end
end
