# Windows signing (SignPath Foundation)

What [SignPath Foundation's terms](https://signpath.org/terms) ask, what is in place now, and
what belongs on the homepage and in GitHub/SignPath settings only once the project is approved.

## Already in place before applying
- **OSI license, no proprietary code:** GNU AGPL v3 ([LICENSE](../LICENSE)); all bundled Go
  packages and built-in `k15`/`k15-arm` systems are OSI-licensed, and Raspberry Pi firmware is
  downloaded at runtime rather than shipped in the binary.
- **Released in the form to be signed:** `v0.1.1` on the
  [Releases page](https://github.com/FileSherlock/k15-studio/releases) ships
  `k15-studio-windows-amd64.exe` and `k15-studio-windows-arm64.exe`, and
  [README.md](../README.md) describes how to download, run and remove them.
- **2FA:** enabled on GitHub (enable it on SignPath.io too when creating the account).
- **CI build and PE metadata:** [`.github/workflows/release.yml`](../.github/workflows/release.yml)
  builds on GitHub-hosted runners (`ubuntu-latest`), runs `go run ./internal/winres` so both
  Windows executables carry a `VS_VERSION_INFO` resource (`ProductName = "k15-studio"`,
  `ProductVersion` and `FileVersion` set to the tag's version, `CompanyName = "FileSherlock"`,
  `OriginalFilename`), and submits them to SignPath once `SIGNPATH_API_TOKEN` and
  `SIGNPATH_ORGANIZATION_ID` are set. [`.github/signpath.xml`](../.github/signpath.xml) checks
  those attributes before signing.

## Applying (`https://signpath.org/apply`)
- Link **[FileSherlock/k15](https://github.com/FileSherlock/k15)** alongside this repository as
  the parent project by the same author (`k15-studio` is its desktop/local-page companion):
  SignPath Foundation checks project reputation for downloadable executables, and `k15` carries
  that history.
- What is signed: the project's own two standalone Go executables
  (`k15-studio-windows-amd64.exe` and `k15-studio-windows-arm64.exe`), built from source on
  GitHub-hosted runners in `.github/workflows/release.yml`.

## Once SignPath asks or approves (not in `README.md` yet)

### 1. Add the `Code signing policy` section to `README.md`
SignPath Foundation's terms require the exact heading **Code signing policy** on the project's
homepage (`README.md`) and a link to it where downloads/releases are offered (in `## Get it`
and in release notes). Keep it out of `README.md` while Windows releases are still unsigned;
add it when SignPath asks during onboarding or approves:

```markdown
## Code signing policy
Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

- Committers, reviewers and approvers: [FileSherlock](https://github.com/FileSherlock) (pull
  requests from others are reviewed before they are merged, and every release signing request
  is approved by hand).
- Privacy policy: This program will not transfer any information to other networked systems
  unless specifically requested by the user or the person installing or operating it. When
  asked to publish, write a Raspberry Pi card or check your sites, it talks only to the
  hosts and services that task names: Let's Encrypt, `api.hetzner.cloud`, `api.linode.com`,
  `github.com/raspberrypi/firmware`, and your own servers and Raspberry Pis.
```

And in `## Get it` in `README.md`, replace the SmartScreen sentence for Windows with a link to
`[Code signing policy](#code-signing-policy)`.

### 2. Configure SignPath.io and GitHub Actions
1. Enable 2FA on SignPath.io.
2. Install the [SignPath GitHub App](https://github.com/apps/signpath) on
   `FileSherlock/k15-studio`, add `GitHub.com` as a Trusted Build System in SignPath, and link
   it to the `k15-studio` project.
3. Paste [`.github/signpath.xml`](../.github/signpath.xml) into the project's default Artifact
   Configuration on SignPath.io (or give it a slug and set the repository variable
   `SIGNPATH_ARTIFACT_CONFIGURATION` to that slug).
4. Check the two signing policies on the `k15-studio` project in SignPath:
   - `test-signing`: test certificate, origin verification on, automatic signing (used by
     `workflow_dispatch` runs).
   - `release-signing`: SignPath Foundation certificate, origin verification on, manual
     approval by `FileSherlock` (used by `v*` tags; `release.yml` waits up to two hours).
5. Create a CI submitter API token in SignPath and set in GitHub (`Settings → Secrets and
   variables → Actions`, or with `gh`):
   ```bash
   gh secret set SIGNPATH_API_TOKEN
   gh variable set SIGNPATH_ORGANIZATION_ID --body "<organization-uuid>"
   ```
   (If the SignPath project slug is not `k15-studio`, also set `SIGNPATH_PROJECT_SLUG`. Setting
   `WINDOWS_SIGNING=off` skips signing if a release ever has to go out without SignPath.)
6. Run **Actions → release → Run workflow** once to test the pipeline under `test-signing`,
   then tag the next `v*` release and approve the signing request in SignPath.

### 3. Windows warnings after signing
- **UAC** (writing a microSD card on Windows): a valid Authenticode signature immediately
  replaces the yellow "Unknown publisher" prompt with a verified prompt (*SignPath Foundation*).
- **SmartScreen** (first run of a newly downloaded `.exe`): Microsoft removed instant
  SmartScreen bypass even for EV certificates, so while SignPath Foundation's certificate has
  existing publisher reputation, a brand-new `.exe` hash can still prompt on its very first
  downloads until enough runs accumulate or the signed `.exe` is submitted once to
  [Microsoft's file submission page](https://www.microsoft.com/en-us/wdsi/filesubmission).
