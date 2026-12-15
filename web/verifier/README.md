# Local Enclava verifier

Build the static release with `./web/verifier/build.sh`, then serve the repository root with
`python3 -m http.server 8000` and open `http://localhost:8000/web/verifier/`. The page loads only
local assets and fetches the target's reserved proof endpoints directly: the proof bundle, and the
three material blobs it names when the target answers with proof bundle v2. A target without v2
answers v1 and is verified as before. Do not run it with `file://`, whose module and fetch behavior
differs between browsers.

Tagged GitHub releases publish the deterministic archive, its hashes, bundled schemas/version, and
an independently signed example policy. Verify either artifact with:

```sh
cosign verify-blob --bundle enclava-verifier-web.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github.com/enclava-labs/cap/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  enclava-verifier-web.tar.gz

cosign verify-blob --bundle example-policy.json.sigstore.json \
  --certificate-identity-regexp '^https://github.com/enclava-labs/cap/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  example-policy.json
```

The example policy is illustrative and pins one recorded Prove-It fixture. Select and authenticate
a policy for the deployment you intend to verify; never accept one supplied by the target.
