# Reviewed topic lenses

A publisher signs a map from topics to existing section IDs. The browser verifies the
map and returns the selected anchor. It never rewrites the leaflet or sends the
selected topic to the focusing server. The existing GH focus API is separate.

## Publisher and operator

1. Hash the exact published leaflet bytes with SHA-256. Review the rendered section
   IDs, product or batch scope, document revision, market and language. Include that
   evidence reference in the manifest. The synthetic example is deliberately expired.
   Set issuedAt and expiresAt to UTC Unix milliseconds for an agreed review window.
2. Sign the manifest using an Ed25519 PEM key held outside the repository:

       node reviewed-lenses/sign.mjs manifest.json private-key.pem > candidate.json

3. Compute the lowercase SHA-256 of the entire candidate file. Atomically install it
   as <digest>.json in a public-packages-only directory mounted read-only at
   REVIEWED_LENS_DIR in the focusing manager. Publish the digest in the verified
   current assignment only after installation. The route, relative to BASE_PATH, is
   GET /v1/reviewed-lenses/{packageId}. It returns the exact signed bytes.
4. Withdraw by removing the active assignment and package. Recheck assignment and
   source status on each scan and before using a cached view. A publisher status
   feed, key provisioning and PTP assignment integration must be supplied by the
   consuming deployment. Use the existing reader warning/fallback behaviour when
   current status cannot be established.

## Reader

Import focusTopic from reader.mjs in a secure browser context with Web Crypto
Ed25519 support. Provide the public CryptoKey pinned for the resolved publisher;
never take a verification key or active package ID from the package itself.
Use the exact original bytes before XML parsing or reserialization. Supply section
IDs from the currently rendered leaflet, including duplicates. Pass product-level
batch as null only when the verified assignment is actually product-level.

    const anchor = await focusTopic({
      envelopeBytes, packageId, publicKey, sourceBytes, scope,
      anchors: renderedSectionIds, topic: selectedTopic, status: resolutionStatus
    });

Only the explicit status 'current' enables focusing. A null result keeps the
official leaflet view. On a scan change cancel or discard pending results before
navigating. Use a scoped element lookup on the current document. Treat IDs as
data. Do not insert them into HTML. This package implements section navigation.
The test fixture carries no medical advice.

Run npm run test:reviewed-lenses from the repository root with Node 22 or later,
then npm test -- --runInBand for the manager routes and regression suite.
